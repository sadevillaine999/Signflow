#ifndef SIGNFLOW_IOS_CORE_H
#define SIGNFLOW_IOS_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SignflowFfiResult {
    int32_t ok;
    char *json_utf8;
    char *error_utf8;
} SignflowFfiResult;

SignflowFfiResult signflow_validate_pairing_json(const char *pairing_path_utf8);
SignflowFfiResult signflow_vault_seal(
    const char *key_b64_utf8,
    const char *aad_utf8,
    const char *plaintext_json_utf8
);
SignflowFfiResult signflow_vault_open(
    const char *key_b64_utf8,
    const char *aad_utf8,
    const char *envelope_utf8
);
SignflowFfiResult signflow_probe_loopback(
    const char *host_utf8,
    uint16_t port,
    const char *pairing_path_utf8
);
SignflowFfiResult signflow_list_installed_apps(
    const char *host_utf8,
    uint16_t port,
    const char *pairing_path_utf8
);
SignflowFfiResult signflow_refresh_apps(const char *config_json_utf8);
SignflowFfiResult signflow_auth_start(const char *request_json_utf8);
SignflowFfiResult signflow_auth_respond(const char *request_json_utf8);
int32_t signflow_auth_cancel(uint64_t handle);
void signflow_free_result(SignflowFfiResult result);

#ifdef __cplusplus
}
#endif

#endif /* SIGNFLOW_IOS_CORE_H */
