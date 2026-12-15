// Compile the actual macOS channel implementation into this isolated fixture.
#import "../../src/xpc_control_channel.m"
#include <assert.h>

static void check_peer_queue(void) {
    static char marker;
    dispatch_queue_t queue = dispatch_queue_create("fixture.peer", DISPATCH_QUEUE_SERIAL);
    dispatch_queue_set_specific(queue, &marker, &marker, NULL);
    dispatch_semaphore_t seen = dispatch_semaphore_create(0);
    xpc_connection_t listener = xpc_connection_create(NULL, queue);
    xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
        if (xpc_get_type(peer) != XPC_TYPE_CONNECTION) return;
        activate_peer(peer, queue, ^(xpc_object_t event) {
            if (xpc_get_type(event) != XPC_TYPE_DICTIONARY) return;
            assert(dispatch_get_specific(&marker) == &marker);
            xpc_connection_cancel(peer);
            dispatch_semaphore_signal(seen);
        });
    });
    xpc_connection_t sender = xpc_connection_create_from_endpoint(xpc_endpoint_create(listener));
    xpc_connection_resume(listener);
    xpc_connection_set_event_handler(sender, ^(xpc_object_t event) { (void)event; });
    xpc_connection_resume(sender);
    xpc_connection_send_message(sender, xpc_dictionary_create(NULL, NULL, 0));
    assert(!dispatch_semaphore_wait(seen, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)));
    xpc_connection_cancel(sender);
    xpc_connection_cancel(listener);
}

// The fixture supplies only the identity decision; the actual handler receives
// ordinary XPC messages with real reply contexts on its serial peer queue.
@interface FixtureChannel : OtttoControlChannel {
@public
    bool allowHello, allowOperation, peerDisconnected, serverMayClose, replyNearDeadline;
    uint64_t returnedAt, closedAt;
    dispatch_semaphore_t returned;
}
@end
@implementation FixtureChannel
- (bool)acceptsSender:(xpc_object_t)event peer:(xpc_connection_t)peer {
    return xpc_dictionary_get_value(event, "control_hello") ? allowHello : allowOperation;
}
- (void)finish {
    assert(peerDisconnected || serverMayClose);
    if (!closed) closedAt = monotonic_ns();
    [super finish];
}
- (void)workerReturned {
    returnedAt = monotonic_ns();
    if (replyNearDeadline) {
        // Runs just before the reply: less budget is left than the reply grace.
        @synchronized (self) { deadline = returnedAt + NSEC_PER_SEC / 2; }
        [self arm];
    }
    [super workerReturned];
    dispatch_semaphore_signal(returned);
}
@end

struct DispatchProbe {
    dispatch_semaphore_t entered, proceed;
    _Atomic unsigned calls;
    bool setup;
};

static void wait_for(dispatch_semaphore_t signal) {
    assert(!dispatch_semaphore_wait(signal, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)));
}

static char *process_fixture(const char *data, size_t size, void *channel, void *context) {
    struct DispatchProbe *probe = context;
    assert(size == 2 && !memcmp(data, "{}", 2));
    atomic_fetch_add(&probe->calls, 1);
    if (probe->setup) {
        assert(ottto_app_work_queue_setup(channel));
        assert(ottto_app_work_begin(channel, true));
    }
    dispatch_semaphore_signal(probe->entered);
    wait_for(probe->proceed);
    return strdup("{}");
}

static xpc_object_t exchange(xpc_connection_t sender, xpc_object_t frame) {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block xpc_object_t received;
    xpc_connection_send_message_with_reply(sender, frame, NULL, ^(xpc_object_t reply) {
        received = reply;
        dispatch_semaphore_signal(done);
    });
    wait_for(done);
    assert(xpc_get_type(received) == XPC_TYPE_DICTIONARY);
    return received;
}

static xpc_object_t request_frame(bool extraKey) {
    xpc_object_t frame = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(frame, "request", "{}");
    if (extraKey) xpc_dictionary_set_bool(frame, "other", true);
    return frame;
}

// Serves one peer; disconnected is signalled once the channel's peer connection ends.
static FixtureChannel *open_channel(struct DispatchProbe *probe, bool helloAllowed, bool operationAllowed,
                                    bool timed, dispatch_semaphore_t disconnected, xpc_connection_t *out) {
    FixtureChannel *channel = [FixtureChannel reserveChannel];
    assert(channel);
    channel->allowHello = helloAllowed;
    channel->allowOperation = operationAllowed;
    channel->returned = dispatch_semaphore_create(0);
    channel->queue = dispatch_queue_create("fixture.dispatch", DISPATCH_QUEUE_SERIAL);
    channel->deadline = monotonic_ns() + admission_ns;
    channel->process = process_fixture;
    channel->daemon = probe;
    if (timed) {
        channel->timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, channel->queue);
        dispatch_source_set_event_handler(channel->timer, ^{ [channel arm]; });
        dispatch_source_set_timer(channel->timer, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
        dispatch_resume(channel->timer);
    }
    channel->listener = xpc_connection_create(NULL, channel->queue);
    xpc_connection_set_event_handler(channel->listener, ^(xpc_object_t peer) {
        if (xpc_get_type(peer) != XPC_TYPE_CONNECTION) return;
        channel->client = peer;
        activate_peer(peer, channel->queue, ^(xpc_object_t event) {
            bool peerClosed = event == XPC_ERROR_CONNECTION_INVALID || event == XPC_ERROR_CONNECTION_INTERRUPTED;
            if (peerClosed) channel->peerDisconnected = true;
            [channel handleEvent:event peer:peer];
            if (peerClosed) dispatch_semaphore_signal(disconnected);
        });
    });
    xpc_connection_t sender = xpc_connection_create_from_endpoint(xpc_endpoint_create(channel->listener));
    xpc_connection_resume(channel->listener);
    xpc_connection_set_event_handler(sender, ^(xpc_object_t event) { (void)event; });
    xpc_connection_resume(sender);
    xpc_object_t hello = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(hello, "control_hello", version);
    xpc_object_t ack = exchange(sender, hello);
    assert((xpc_dictionary_get_uint64(ack, "control_hello") == version) == helloAllowed);
    *out = sender;
    return channel;
}

static void check_dispatch(bool helloAllowed, bool operationAllowed, bool extraKey) {
    struct DispatchProbe probe = {dispatch_semaphore_create(0), dispatch_semaphore_create(0), 0, false};
    dispatch_semaphore_t disconnected = dispatch_semaphore_create(0);
    xpc_connection_t sender;
    open_channel(&probe, helloAllowed, operationAllowed, false, disconnected, &sender);
    xpc_object_t frame = request_frame(extraKey);
    if (helloAllowed && operationAllowed && !extraKey) {
        dispatch_semaphore_t finished = dispatch_semaphore_create(0);
        xpc_connection_send_message_with_reply(sender, frame, NULL, ^(xpc_object_t reply) {
            assert(xpc_get_type(reply) == XPC_TYPE_DICTIONARY);
            const char *response = xpc_dictionary_get_string(reply, "response");
            assert(response && !strcmp(response, "{}"));
            dispatch_semaphore_signal(finished);
        });
        wait_for(probe.entered);
        assert(xpc_dictionary_get_string(exchange(sender, request_frame(false)), "error"));
        dispatch_semaphore_signal(probe.proceed);
        wait_for(finished);
        assert(xpc_dictionary_get_string(exchange(sender, request_frame(false)), "error"));
        assert(atomic_load(&probe.calls) == 1);
    } else {
        assert(xpc_dictionary_get_string(exchange(sender, frame), "error"));
        assert(atomic_load(&probe.calls) == 0);
    }
    xpc_connection_cancel(sender);
    wait_for(disconnected);
    assert(atomic_load(&channels) == 0);
}

enum CloseCase { AFTER_REPLY, AFTER_REPLY_NEAR_DEADLINE, DEADLINE_DURING_WORK, PEER_DURING_WORK };

// A setup channel closed by the server after its reply, or by its deadline or
// its peer while the worker runs, answers at most once and returns both slots
// once the worker is done.
static void check_close(enum CloseCase closeCase) {
    bool peerCloses = closeCase == PEER_DURING_WORK;
    bool duringWork = peerCloses || closeCase == DEADLINE_DURING_WORK;
    struct DispatchProbe probe = {dispatch_semaphore_create(0), dispatch_semaphore_create(0), 0, true};
    dispatch_semaphore_t disconnected = dispatch_semaphore_create(0), answered = dispatch_semaphore_create(0);
    xpc_connection_t sender;
    FixtureChannel *channel = open_channel(&probe, true, true, true, disconnected, &sender);
    channel->serverMayClose = !peerCloses;
    channel->replyNearDeadline = closeCase == AFTER_REPLY_NEAR_DEADLINE;
    __block unsigned answers = 0;
    __block bool answerOk = false;
    xpc_connection_send_message_with_reply(sender, request_frame(false), NULL, ^(xpc_object_t reply) {
        answers++;
        answerOk = xpc_get_type(reply) == XPC_TYPE_DICTIONARY;
        dispatch_semaphore_signal(answered);
    });
    wait_for(probe.entered);
    assert(atomic_load(&setups) == 1 && atomic_load(&channels) == 1);
    if (!duringWork) {
        dispatch_semaphore_signal(probe.proceed);
        wait_for(answered);
        assert(answerOk);
        wait_for(channel->returned);
        // The reply frees the setup slot and leaves exactly the reply grace.
        dispatch_sync(channel->queue, ^{
            assert(channel->deadline >= channel->returnedAt + reply_grace_ns);
            assert(channel->deadline <= monotonic_ns() + reply_grace_ns);
            assert(atomic_load(&setups) == 0 && atomic_load(&channels) == 1);
        });
        // The peer stays connected, so only the channel's own timer closes it.
    } else if (peerCloses) {
        xpc_connection_cancel(sender);
    } else {
        dispatch_async(channel->queue, ^{
            @synchronized (channel) { channel->deadline = monotonic_ns() + 1000000; }
            [channel arm];
        });
    }
    wait_for(disconnected);
    if (duringWork) {
        wait_for(answered);
        assert(!answerOk);
        assert(atomic_load(&setups) == 1 && atomic_load(&channels) == 1);
        dispatch_semaphore_signal(probe.proceed);
        wait_for(channel->returned);
    }
    dispatch_sync(channel->queue, ^{
        assert(duringWork || channel->closedAt >= channel->returnedAt + reply_grace_ns);
    });
    assert(answers == 1 && atomic_load(&probe.calls) == 1);
    assert(atomic_load(&setups) == 0 && atomic_load(&channels) == 0);
    if (!peerCloses) xpc_connection_cancel(sender);
}

int main(void) {
    @autoreleasepool {
        check_peer_queue();
        for (unsigned i = 0; i < 200; i++) {
            @autoreleasepool { check_dispatch(true, true, false); }
        }
        check_dispatch(false, false, false);
        check_dispatch(true, false, false);
        check_dispatch(true, true, true);
        check_close(AFTER_REPLY);
        check_close(AFTER_REPLY_NEAR_DEADLINE);
        check_close(DEADLINE_DURING_WORK);
        check_close(PEER_DURING_WORK);
        NSMutableArray<OtttoControlChannel *> *leases = [NSMutableArray new];
        for (NSUInteger i = 0; i < 8; i++) {
            OtttoControlChannel *item = [OtttoControlChannel reserveChannel];
            assert(item);
            item->queue = dispatch_queue_create("fixture", DISPATCH_QUEUE_SERIAL);
            item->deadline = monotonic_ns() + admission_ns;
            [leases addObject:item];
        }
        assert(![OtttoControlChannel reserveChannel]);
        for (NSUInteger i = 0; i < 7; i++) {
            assert(ottto_app_work_queue_setup((__bridge void *)leases[i]));
        }
        @autoreleasepool {
            OtttoControlChannel *terminal = leases.lastObject;
            assert(!ottto_app_work_queue_setup((__bridge void *)terminal));
            terminal->welcomed = true;
            assert([terminal takeRequest]);
            assert(![terminal takeRequest]);
            assert(ottto_app_work_begin((__bridge void *)terminal, false));
            dispatch_sync(terminal->queue, ^{ [terminal finish]; });
            assert(!ottto_app_work_live((__bridge void *)terminal));
            assert(![OtttoControlChannel reserveChannel]);
            dispatch_sync(terminal->queue, ^{ [terminal workerReturned]; });
            assert(atomic_load(&channels) == 7);
            [leases removeLastObject];
            terminal = nil;
        }
        OtttoControlChannel *replyPending = [OtttoControlChannel reserveChannel];
        assert(replyPending);
        replyPending->queue = dispatch_queue_create("fixture.reply", DISPATCH_QUEUE_SERIAL);
        dispatch_sync(replyPending->queue, ^{
            replyPending->deadline = monotonic_ns() + admission_ns;
            replyPending->welcomed = true;
            assert([replyPending takeRequest]);
            [replyPending workerReturned];
            assert(atomic_load(&channels) == 8);
            [replyPending finish];
            [replyPending finish];
            assert(atomic_load(&channels) == 7);
        });
        OtttoControlChannel *idle = leases.firstObject;
        idle->deadline = monotonic_ns() + admission_ns;
        assert(ottto_app_work_live((__bridge void *)idle));
        idle->deadline = monotonic_ns();
        assert(!ottto_app_work_live((__bridge void *)idle));
        assert(!ottto_app_work_begin((__bridge void *)idle, true));
    }
    return 0;
}
