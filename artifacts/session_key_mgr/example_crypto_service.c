#define _POSIX_C_SOURCE 200809L

#include "session_key_mgr.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct mock_hsm {
    uint64_t next_iv;
} mock_hsm_t;

/*
 * This is a transport-shaped mock.  A real service replaces the XOR loop
 * with CCA/EP11/ICSF/PKCS#11 encrypt calls and supplies a fresh IV/nonce
 * for every operation.
 */
static int mock_hsm_encrypt(mock_hsm_t *hsm, uint64_t hardware_key,
                            const uint8_t *plaintext, size_t length,
                            uint64_t *iv_out, uint8_t *ciphertext)
{
    size_t index;
    uint64_t iv;

    if (hsm == NULL || plaintext == NULL || ciphertext == NULL ||
        iv_out == NULL)
        return -1;

    iv = hsm->next_iv++;
    *iv_out = iv;
    for (index = 0; index < length; index++) {
        ciphertext[index] = (uint8_t)(
            plaintext[index] ^ (uint8_t)(hardware_key + iv + index));
    }
    return 0;
}

static void example_key_cleanup(const skm_key_info_t *key, void *user_data)
{
    unsigned *cleanup_count = (unsigned *)user_data;

    if (key == NULL || cleanup_count == NULL)
        return;

    (*cleanup_count)++;
    printf("hsm cleanup: lease=%016llx hardware_key=%llu\n",
           (unsigned long long)key->handle,
           (unsigned long long)key->hardware_handle);
}

int main(void)
{
    skm_config_t config;
    skm_manager_t *manager = NULL;
    skm_session_id_t session = 0;
    skm_key_handle_t key_lease_a = 0;
    skm_key_handle_t key_lease_b = 0;
    skm_key_info_t key_info;
    skm_key_request_t request;
    mock_hsm_t hsm = { .next_iv = 0x1000u };
    unsigned cleanup_count = 0;
    const uint8_t plaintext[] = "same plaintext, fresh IV and unique lease";
    uint8_t ciphertext_a[sizeof(plaintext)];
    uint8_t ciphertext_b[sizeof(plaintext)];
    uint64_t iv_a = 0;
    uint64_t iv_b = 0;
    int rc;

    if (skm_config_default(&config) != SKM_OK)
        return 2;
    config.max_sessions = 16;
    config.max_keys = 64;
    config.key_cleanup = example_key_cleanup;
    config.cleanup_user_data = &cleanup_count;

    rc = skm_create(&config, &manager);
    if (rc != SKM_OK) {
        printf("skm_create failed: %s\n", skm_strerror(rc));
        return 2;
    }

    rc = skm_session_open(manager, &session);
    if (rc != SKM_OK) {
        printf("skm_session_open failed: %s\n", skm_strerror(rc));
        skm_destroy(manager);
        return 2;
    }

    memset(&request, 0, sizeof(request));
    request.hardware_handle = 0x48534d2d41455331ULL;

    rc = skm_key_acquire(manager, session, &request, &key_lease_a);
    if (rc != SKM_OK) {
        printf("skm_key_acquire A failed: %s\n", skm_strerror(rc));
        skm_session_close(manager, session);
        skm_destroy(manager);
        return 2;
    }

    rc = skm_key_get(manager, key_lease_a, &key_info);
    if (rc != SKM_OK) {
        printf("skm_key_get A failed: %s\n", skm_strerror(rc));
        skm_key_release(manager, key_lease_a);
        skm_session_close(manager, session);
        skm_destroy(manager);
        return 2;
    }

    if (mock_hsm_encrypt(&hsm, key_info.hardware_handle, plaintext,
                         sizeof(plaintext) - 1, &iv_a, ciphertext_a) != 0)
        return 2;

    /* A second independent operation gets a fresh lease/handle. */
    rc = skm_key_acquire(manager, session, &request, &key_lease_b);
    if (rc != SKM_OK) {
        printf("skm_key_acquire B failed: %s\n", skm_strerror(rc));
        skm_key_release(manager, key_lease_a);
        skm_session_close(manager, session);
        skm_destroy(manager);
        return 2;
    }

    rc = skm_key_get(manager, key_lease_b, &key_info);
    if (rc != SKM_OK || key_info.hardware_handle != request.hardware_handle) {
        printf("skm_key_get B failed or binding mismatch\n");
        skm_key_release(manager, key_lease_b);
        skm_key_release(manager, key_lease_a);
        skm_session_close(manager, session);
        skm_destroy(manager);
        return 2;
    }

    if (mock_hsm_encrypt(&hsm, key_info.hardware_handle, plaintext,
                         sizeof(plaintext) - 1, &iv_b, ciphertext_b) != 0)
        return 2;

    rc = skm_key_acquire(manager, UINT64_C(0xdeadbeefcafef00d), &request,
                         &(skm_key_handle_t){ 0 });
    if (rc != SKM_E_BAD_SESSION) {
        printf("forged session was not rejected: rc=%d (%s)\n",
               rc, skm_strerror(rc));
        return 1;
    }

    printf("lease_a=%016llx iv_a=%016llx\n",
           (unsigned long long)key_lease_a, (unsigned long long)iv_a);
    printf("lease_b=%016llx iv_b=%016llx\n",
           (unsigned long long)key_lease_b, (unsigned long long)iv_b);
    printf("ciphertexts_differ=%d leases_unique=%d\n",
           memcmp(ciphertext_a, ciphertext_b, sizeof(ciphertext_a)) != 0,
           key_lease_a != key_lease_b);

    if (skm_key_release(manager, key_lease_a) != SKM_OK ||
        skm_key_release(manager, key_lease_b) != SKM_OK)
        return 2;
    if (skm_session_close(manager, session) != SKM_OK)
        return 2;
    if (skm_destroy(manager) != SKM_OK)
        return 2;
    if (cleanup_count != 2) {
        printf("cleanup count mismatch: %u\n", cleanup_count);
        return 1;
    }

    printf("EXAMPLE_PASS cleanups=%u\n", cleanup_count);
    return 0;
}
