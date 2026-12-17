// One app operation on a short-lived, authenticated XPC connection.
#import <Foundation/Foundation.h>
#import "xpc_control_channel.h"
#include <limits.h>
#include <stdatomic.h>
#include <time.h>
#include <unistd.h>

static const uint64_t version = 2;
// The five-second admission window covers both hellos and waiting for the
// operation lock. Once admitted, the channel has a 120-second setup budget or
// a 30-second Terminal budget. Cancellation closes the channel; an external
// operation already committed finishes its bookkeeping without a retry.
// The setup slot is freed when the worker returns. After the reply the peer
// closes the channel; if it does not, the channel closes two seconds later,
// however much of its budget was left. A channel replies to one operation, so
// this happens once.
static const uint64_t admission_ns = 5 * NSEC_PER_SEC;
static const uint64_t setup_ns = 120 * (uint64_t)NSEC_PER_SEC;
static const uint64_t terminal_ns = 30 * (uint64_t)NSEC_PER_SEC;
static const uint64_t reply_grace_ns = 2 * NSEC_PER_SEC;
static _Atomic unsigned channels;
static _Atomic unsigned setups;

static bool reserve(_Atomic unsigned *count, unsigned limit) {
    unsigned n = atomic_load(count);
    while (n < limit) {
        if (atomic_compare_exchange_weak(count, &n, n + 1)) return true;
    }
    return false;
}

static uint64_t monotonic_ns(void) { return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW); }

static bool signed_message(xpc_object_t message, xpc_connection_t peer,
                           SecRequirementRef requirement, ottto_check_app_path_t check_path) {
    if (!requirement || xpc_connection_get_euid(peer) != geteuid()) return false;
    SecCodeRef sender = NULL;
    CFURLRef location = NULL;
    char path[PATH_MAX];
    bool ok = SecCodeCreateWithXPCMessage(message, kSecCSDefaultFlags, &sender) == errSecSuccess &&
              SecCodeCheckValidity(sender, kSecCSNoNetworkAccess, requirement) == errSecSuccess &&
              SecCodeCopyPath((SecStaticCodeRef)sender, kSecCSDefaultFlags, &location) == errSecSuccess &&
              CFURLGetFileSystemRepresentation(location, true, (UInt8 *)path, sizeof(path)) &&
              check_path(path);
    if (location) CFRelease(location);
    if (sender) CFRelease(sender);
    return ok;
}

static void failure(xpc_connection_t peer, xpc_object_t event, const char *reason) {
    xpc_object_t reply = xpc_dictionary_create_reply(event);
    if (reply) {
        xpc_dictionary_set_string(reply, "error", reason);
        xpc_connection_send_message(peer, reply);
    }
}

// Peers delivered by listeners have a default target queue of their own.
static void activate_peer(xpc_connection_t peer, dispatch_queue_t target, xpc_handler_t handler) {
    xpc_connection_set_target_queue(peer, target);
    xpc_connection_set_event_handler(peer, handler);
    xpc_connection_resume(peer);
}

@interface OtttoControlChannel : NSObject {
@public
    dispatch_queue_t queue;
    xpc_connection_t listener, client;
    dispatch_source_t timer;
    SecRequirementRef requirement;
    NSString *requirementText;
    ottto_check_app_path_t checkPath;
    ottto_control_request_t process;
    void *daemon;
    // All XPC/timer operations run on queue. Worker checks use the same lock
    // as cancellation, so queued work can check immediately before it starts.
    uint64_t deadline;
    bool closed, started, setupSlot, setupReleased, welcomed, used, workerActive, released;
}
+ (instancetype)reserveChannel NS_RETURNS_RETAINED;
- (void)handleEvent:(xpc_object_t)event peer:(xpc_connection_t)connection;
- (bool)takeRequest;
- (void)finish;
- (void)workerReturned;
- (void)arm;
- (void)accept:(xpc_connection_t)connection;
@end

@implementation OtttoControlChannel
+ (instancetype)reserveChannel {
    if (!reserve(&channels, 8)) return nil;
    return [self new];
}
- (bool)takeRequest {
    if (closed || !welcomed || used || monotonic_ns() >= deadline) return false;
    used = true;
    workerActive = true;
    return true;
}
// setupSlot stays set so the channel cannot queue a second setup.
- (void)releaseSetup {
    if (!setupSlot || setupReleased) return;
    setupReleased = true;
    atomic_fetch_sub(&setups, 1);
}
- (void)releaseSlots {
    if (released) return;
    released = true;
    [self releaseSetup];
    atomic_fetch_sub(&channels, 1);
}

- (void)dealloc {
    if (requirement) CFRelease(requirement);
    [self releaseSlots];
}

- (void)workerReturned {
    workerActive = false;
    [self releaseSetup];
    if (closed) [self releaseSlots];
}

- (void)finish {
    @synchronized (self) {
        if (closed) return;
        closed = true;
    }
    if (!workerActive) [self releaseSlots];
    if (timer) { dispatch_source_cancel(timer); timer = nil; }
    if (listener) { xpc_connection_cancel(listener); listener = nil; }
    if (client) { xpc_connection_cancel(client); client = nil; }
}
- (void)arm {
    if (!timer) return;
    uint64_t now = monotonic_ns();
    uint64_t end;
    @synchronized (self) { end = deadline; }
    if (now >= end) { [self finish]; return; }
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(end-now)),
                              DISPATCH_TIME_FOREVER, 0);
}

- (void)accept:(xpc_connection_t)connection {
    if (@available(macOS 12.0, *)) {} else { xpc_connection_cancel(connection); return; }
    if (closed || client ||
        xpc_connection_get_euid(connection) != geteuid() ||
        xpc_connection_set_peer_code_signing_requirement(connection, requirementText.UTF8String) != 0) {
        xpc_connection_cancel(connection);
        return;
    }
    client = connection;
    activate_peer(connection, queue, ^(xpc_object_t event) {
        [self handleEvent:event peer:connection];
    });
}

- (bool)acceptsSender:(xpc_object_t)event peer:(xpc_connection_t)peer {
    return signed_message(event, peer, requirement, checkPath);
}

- (void)handleEvent:(xpc_object_t)event peer:(xpc_connection_t)connection {
    if (xpc_get_type(event) != XPC_TYPE_DICTIONARY) { [self finish]; return; }
    if (self->closed || self->used || xpc_dictionary_get_count(event) != 1 ||
        ![self acceptsSender:event peer:connection]) {
        failure(connection, event, "control bootstrap unavailable");
        return;
    }
    if (!self->welcomed) {
        if (xpc_dictionary_get_uint64(event, "control_hello") != version) {
            failure(connection, event, "control bootstrap unavailable"); return;
        }
        xpc_object_t reply = xpc_dictionary_create_reply(event);
        if (!reply) { [self finish]; return; }
        self->welcomed = true;
        xpc_dictionary_set_uint64(reply, "control_hello", version);
        xpc_connection_send_message(connection, reply);
        return;
    }
    xpc_object_t payload = xpc_dictionary_get_value(event, "request");
    xpc_object_t reply = xpc_dictionary_create_reply(event);
    if (!reply || !payload || xpc_get_type(payload) != XPC_TYPE_STRING ||
        xpc_string_get_length(payload) > 65536 || xpc_string_get_length(payload) == 0) {
        failure(connection, event, "control bootstrap unavailable"); return;
    }
    if (![self takeRequest]) {
        failure(connection, event, "control bootstrap unavailable"); return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        char *result = self->process(xpc_string_get_string_ptr(payload),
                                     xpc_string_get_length(payload), (__bridge void *)self, self->daemon);
        dispatch_async(self->queue, ^{
            [self workerReturned];
            if (!self->closed && result && ottto_app_work_live((__bridge void *)self)) {
                xpc_dictionary_set_string(reply, "response", result);
                // Closing now could reach the peer before its reply, so the
                // peer closes; a short grace bounds how long it holds the slot.
                xpc_connection_send_message(connection, reply);
                // The grace replaces the budget: a reply sent just before the
                // deadline needs it too.
                @synchronized (self) { self->deadline = monotonic_ns() + reply_grace_ns; }
                [self arm];
            } else { [self finish]; }
            free(result);
        });
    });
}
@end

bool ottto_app_work_live(void *opaque) {
    OtttoControlChannel *channel = (__bridge OtttoControlChannel *)opaque;
    @synchronized (channel) { return !channel->closed && monotonic_ns() < channel->deadline; }
}

bool ottto_app_work_queue_setup(void *opaque) {
    OtttoControlChannel *channel = (__bridge OtttoControlChannel *)opaque;
    @synchronized (channel) {
        if (channel->closed || monotonic_ns() >= channel->deadline || channel->setupSlot || !reserve(&setups, 7)) return false;
        channel->setupSlot = true;
        return true;
    }
}

bool ottto_app_work_begin(void *opaque, bool setup) {
    OtttoControlChannel *channel = (__bridge OtttoControlChannel *)opaque;
    @synchronized (channel) {
        uint64_t now = monotonic_ns();
        if (channel->closed || channel->started || now >= channel->deadline) return false;
        // Preserve one of eight operation slots for Terminal preparation.
        if (setup != channel->setupSlot) return false;
        channel->started = true;
        channel->deadline = now + (setup ? setup_ns : terminal_ns);
    }
    dispatch_async(channel->queue, ^{ [channel arm]; });
    return true;
}

void ottto_control_bootstrap(xpc_object_t event, xpc_connection_t peer,
                             SecRequirementRef requirement, const char *scope,
                             ottto_check_app_path_t check_path, ottto_control_request_t request,
                             void *context) {
    if (@available(macOS 12.0, *)) {} else { failure(peer, event, "control bootstrap unavailable"); return; }
    if (!requirement || !scope || xpc_dictionary_get_count(event) != 1 ||
        xpc_dictionary_get_uint64(event, "control_bootstrap") != version) {
        failure(peer, event, "control bootstrap unavailable"); return;
    }
    uint64_t admission_end = monotonic_ns() + admission_ns;
    if (!signed_message(event, peer, requirement, check_path) || monotonic_ns() >= admission_end) {
        failure(peer, event, "control bootstrap unavailable"); return;
    }
    OtttoControlChannel *channel = [OtttoControlChannel reserveChannel];
    if (!channel) { failure(peer, event, "control bootstrap busy"); return; }
    xpc_object_t reply = xpc_dictionary_create_reply(event);
    if (!reply) return;
    CFStringRef text = NULL;
    if (SecRequirementCopyString(requirement, kSecCSDefaultFlags, &text) != errSecSuccess) {
        failure(peer, event, "control bootstrap unavailable"); return;
    }
    channel->requirementText = CFBridgingRelease(text);
    channel->requirement = (SecRequirementRef)CFRetain(requirement);
    channel->checkPath = check_path;
    channel->process = request;
    channel->daemon = context;
    channel->queue = dispatch_queue_create("net.ottto.service.app-operation", DISPATCH_QUEUE_SERIAL);
    channel->listener = xpc_connection_create(NULL, channel->queue);
    channel->timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, channel->queue);
    channel->deadline = admission_end;
    dispatch_source_set_event_handler(channel->timer, ^{ [channel arm]; });
    uint64_t now = monotonic_ns();
    dispatch_source_set_timer(channel->timer, dispatch_time(DISPATCH_TIME_NOW, now < admission_end ? (int64_t)(admission_end - now) : 0), DISPATCH_TIME_FOREVER, 0);
    xpc_connection_set_event_handler(channel->listener, ^(xpc_object_t next) {
        if (xpc_get_type(next) == XPC_TYPE_CONNECTION) [channel accept:(xpc_connection_t)next];
        else [channel finish];
    });
    xpc_endpoint_t endpoint = xpc_endpoint_create(channel->listener);
    xpc_connection_resume(channel->listener);
    dispatch_resume(channel->timer);
    xpc_dictionary_set_value(reply, "control_endpoint", endpoint);
    xpc_dictionary_set_uint64(reply, "control_bootstrap", version);
    xpc_dictionary_set_string(reply, "state_scope", scope);
    xpc_connection_send_message(peer, reply);
}
