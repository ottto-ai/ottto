#include <Security/Security.h>
#include <xpc/xpc.h>

typedef bool (*ottto_check_app_path_t)(const char *);
typedef char *(*ottto_control_request_t)(const char *, size_t, void *, void *);

void ottto_control_bootstrap(xpc_object_t hello, xpc_connection_t peer,
                             SecRequirementRef requirement, const char *scope,
                             ottto_check_app_path_t check_path,
                             ottto_control_request_t request, void *context);
bool ottto_app_work_live(void *channel);
bool ottto_app_work_queue_setup(void *channel);
bool ottto_app_work_begin(void *channel, bool setup);
