/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * mdns_discover.c — Candidate verification, port-8080 serial verification,
 * Wi-Fi device selection, and top-level mDNS discovery orchestration.
 */

#include "mdns_internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void q_mdns_norm_dns(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t len = strlen(src);
    while (len > 0 && src[len - 1] == '.') len--;
    if (len >= cap) len = cap - 1;
    for (size_t i = 0; i < len; ++i)
        dst[i] = (char)tolower((unsigned char)src[i]);
    dst[len] = '\0';
}

int q_mdns_fetch_serial(const char *addr, uint16_t port, int timeout_ms,
                        char *serial_out, size_t serial_cap) {
    if (serial_out && serial_cap > 0) serial_out[0] = '\0';
    if (!addr || !addr[0]) return -1;
    qhttp_resp_t resp;
    memset(&resp, 0, sizeof(resp));
    if (qhttp_reg_call_ex(NULL, addr, port,
                          timeout_ms > 0 ? timeout_ms : Q_WIFI_SERIAL_TIMEOUT_MS,
                          MDNS_MAX_INFO_BYTES, "GET", "/register/information",
                          NULL, &resp, NULL) != QUADERNO_OK) {
        return -1;
    }
    if (resp.status != 200 || !resp.body.data || resp.body.len == 0) {
        qhttp_resp_free(&resp);
        return -1;
    }
    qjson_doc_t *j = qjson_parse(resp.body.data, resp.body.len);
    qhttp_resp_free(&resp);
    const qjson_val_t *root = qjson_root(j);
    if (!j || !qjson_is_obj(root)) {
        qjson_free(j);
        return -1;
    }
    const char *ser = qjson_str(root, "serial_number");
    if (ser && ser[0] && serial_out && serial_cap > 0)
        q_strlcpy(serial_out, ser, serial_cap);
    qjson_free(j);
    return 0;
}

static int state_has_checked(const q_mdns_state_t *st, const char *ip, uint16_t port) {
    for (size_t i = 0; i < st->n_checked; ++i) {
        if (st->checked[i].port == port && strcmp(st->checked[i].ip, ip) == 0) return 1;
    }
    return 0;
}

static void state_mark_checked(q_mdns_state_t *st, const char *ip, uint16_t port) {
    if (st->n_checked < MDNS_MAX_PROBES) {
        q_strlcpy(st->checked[st->n_checked].ip, ip, sizeof(st->checked[st->n_checked].ip));
        st->checked[st->n_checked].port = port;
        st->n_checked++;
    }
}

static int state_inst_has_v4(const q_mdns_state_t *st, const char *inst_key) {
    for (size_t i = 0; i < st->n_found; ++i) {
        if (strcmp(st->found[i].inst_key, inst_key) == 0 && strchr(st->found[i].addr, ':') == NULL)
            return 1;
    }
    return 0;
}

static void state_record_device(q_mdns_state_t *st, const q_mdns_dev_t *dev) {
    int idx = -1;
    for (size_t i = 0; i < st->n_found; ++i) {
        if (dev->serial[0] && st->found[i].serial[0]
            && strcmp(st->found[i].serial, dev->serial) == 0) {
            idx = (int)i;
            break;
        }
        if (!dev->serial[0] && strcmp(st->found[i].inst_key, dev->inst_key) == 0) {
            idx = (int)i;
            break;
        }
    }
    if (idx < 0) {
        if (st->n_found < MDNS_MAX_PROBES)
            st->found[st->n_found++] = *dev;
    } else if (strchr(st->found[idx].addr, ':') != NULL && strchr(dev->addr, ':') == NULL) {
        st->found[idx] = *dev; /* Upgrade IPv6 -> IPv4 for dual-stack device */
    }
}

size_t q_mdns_rank_ips(char raw_ips[][64], size_t n_raw, char out_ips[][64], size_t cap) {
    size_t n = 0;
    for (int pass = 0; pass < 2; ++pass) {
        for (size_t i = 0; i < n_raw && n < cap; ++i) {
            if (!quaderno_is_wifi_addr(raw_ips[i])) continue;
            int is_v6 = (strchr(raw_ips[i], ':') != NULL);
            if ((pass == 0 && is_v6) || (pass == 1 && !is_v6)) continue;
            int dup = 0;
            for (size_t j = 0; j < n; ++j) {
                if (strcmp(out_ips[j], raw_ips[i]) == 0) { dup = 1; break; }
            }
            if (!dup) q_strlcpy(out_ips[n++], raw_ips[i], 64);
        }
    }
    return n;
}

int q_mdns_verify_candidates(const char *inst_name, const char *host, uint16_t port,
                             char raw_ips[][64], size_t n_raw, q_mdns_state_t *st,
                             int64_t deadline_ms, const char *serial_hint,
                             const uint8_t *pinned_der, size_t pinned_len) {
    if (port != QUADERNO_HTTP_PORT) return 0;
    char inst_key[260];
    q_mdns_norm_dns(inst_name, inst_key, sizeof(inst_key));
    if (state_inst_has_v4(st, inst_key)) return 0;

    char ranked[MDNS_MAX_PROBES][64];
    size_t n_ranked = q_mdns_rank_ips(raw_ips, n_raw, ranked, MDNS_MAX_PROBES);
    for (size_t i = 0; i < n_ranked; ++i) {
        if (q_now_ms() >= deadline_ms || st->n_checked >= MDNS_MAX_PROBES) break;
        if (state_has_checked(st, ranked[i], port)) continue;
        state_mark_checked(st, ranked[i], port);

        char serial[64] = { 0 };
        if (q_mdns_fetch_serial(ranked[i], port, Q_WIFI_SERIAL_TIMEOUT_MS,
                                serial, sizeof(serial)) != 0)
            continue;
        if (pinned_der && pinned_len > 0
            && !q_probe_tls_pin(ranked[i], pinned_der, pinned_len, Q_WIFI_SERIAL_TIMEOUT_MS))
            continue;

        q_mdns_dev_t dev;
        memset(&dev, 0, sizeof(dev));
        q_strlcpy(dev.addr, ranked[i], sizeof(dev.addr));
        dev.port = port;
        q_strlcpy(dev.serial, serial, sizeof(dev.serial));
        q_strlcpy(dev.inst_key, inst_key, sizeof(dev.inst_key));
        q_strlcpy(dev.host, host ? host : "", sizeof(dev.host));
        state_record_device(st, &dev);

        if (serial_hint && serial_hint[0] && serial[0] && strcmp(serial, serial_hint) == 0)
            return 1;
        break;
    }
    return 0;
}

static int has_serial_match(const q_mdns_state_t *st, const char *serial_hint) {
    if (!serial_hint || !serial_hint[0]) return st->n_found > 0;
    for (size_t i = 0; i < st->n_found; ++i) {
        if (st->found[i].serial[0] && strcmp(st->found[i].serial, serial_hint) == 0) return 1;
    }
    return 0;
}

static quaderno_err_t choose_wifi_device(const q_mdns_state_t *st, const char *serial_hint,
                                         const q_mdns_dev_t **chosen_out,
                                         char *err_out, size_t err_cap,
                                         q_discover_detail_t *detail_out) {
    if (detail_out) *detail_out = Q_DISC_DETAIL_NONE;
    if (st->n_found == 0) {
        q_strlcpy(err_out,
                  "no QUADERNO found on Wi-Fi via mDNS (_dp_fujitsu._tcp.local)", err_cap);
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    if (serial_hint && serial_hint[0]) {
        for (size_t i = 0; i < st->n_found; ++i) {
            if (st->found[i].serial[0] && strcmp(st->found[i].serial, serial_hint) == 0) {
                *chosen_out = &st->found[i];
                return QUADERNO_OK;
            }
        }
        if (detail_out) *detail_out = Q_DISC_DETAIL_SERIAL_MISMATCH;
        if (err_out && err_cap > 0) {
            snprintf(err_out, err_cap,
                     "the QUADERNO on Wi-Fi (serial %s) isn't the one these credentials "
                     "were paired with (%s)",
                     st->found[0].serial[0] ? st->found[0].serial : st->found[0].addr,
                     serial_hint);
        }
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    if (st->n_found > 1) {
        if (detail_out) *detail_out = Q_DISC_DETAIL_AMBIGUOUS;
        if (err_out && err_cap > 0) {
            snprintf(err_out, err_cap,
                     "%zu QUADERNOs on Wi-Fi: pass explicit addr or serial_hint to pick one",
                     st->n_found);
        }
        return QUADERNO_ERR_DEVICE_NOT_FOUND;
    }
    *chosen_out = &st->found[0];
    return QUADERNO_OK;
}

static quaderno_err_t probe_chosen_wifi_device(const q_mdns_dev_t *chosen,
                                               const uint8_t *pinned_der, size_t pinned_len,
                                               char *err_out, size_t err_cap) {
    /* When pinned_der is provided, q_mdns_verify_candidates() already verified
     * TLS + certificate pin on port 8443 for this candidate; skip duplicate probe. */
    if (pinned_der && pinned_len > 0) return QUADERNO_OK;
    if (!q_probe_tcp(chosen->addr, QUADERNO_HTTPS_PORT, Q_MDNS_PROBE_TIMEOUT_MS)) {
        if (err_out && err_cap > 0) {
            snprintf(err_out, err_cap,
                     "found QUADERNO (%s) on Wi-Fi at %s, but port 8443 did not answer",
                     chosen->serial[0] ? chosen->serial : chosen->host, chosen->addr);
        }
        return QUADERNO_ERR_UNREACHABLE;
    }
    return QUADERNO_OK;
}

quaderno_err_t q_mdns_discover_ex(const char *serial_hint,
                                  const uint8_t *pinned_der, size_t pinned_len,
                                  char *addr_out, size_t addr_cap, int timeout_ms,
                                  char *err_out, size_t err_cap,
                                  q_discover_detail_t *detail_out) {
    if (detail_out) *detail_out = Q_DISC_DETAIL_NONE;
    if (!addr_out || addr_cap == 0) return QUADERNO_ERR_INVALID_ARG;
    q_ensure_winsock();

    int total_ms = timeout_ms > 0 ? timeout_ms : Q_MDNS_DISCOVER_TIMEOUT_MS;
    int64_t deadline = q_now_ms() + total_ms;

    q_mdns_state_t *st = calloc(1, sizeof(*st));
    if (!st) {
        q_strlcpy(err_out, "out of memory", err_cap);
        return QUADERNO_ERR_NOMEM;
    }

    int fast_ms = total_ms < Q_MDNS_FAST_PATH_TIMEOUT_MS ? total_ms : Q_MDNS_FAST_PATH_TIMEOUT_MS;
    q_mdns_browse_platform(st, fast_ms, serial_hint, pinned_der, pinned_len);

    if (!has_serial_match(st, serial_hint) && q_now_ms() < deadline)
        q_mdns_browse_udp(st, deadline, serial_hint, pinned_der, pinned_len);

    const q_mdns_dev_t *chosen = NULL;
    quaderno_err_t rc = choose_wifi_device(st, serial_hint, &chosen, err_out, err_cap, detail_out);
    if (rc == QUADERNO_OK)
        rc = probe_chosen_wifi_device(chosen, pinned_der, pinned_len, err_out, err_cap);
    if (rc == QUADERNO_OK) {
        rc = q_copy_cstr(chosen->addr, addr_out, addr_cap);
        if (rc != QUADERNO_OK)
            q_strlcpy(err_out, "address buffer too small", err_cap);
    }
    free(st);
    return rc;
}

typedef struct {
    quaderno_discovery_t vtable;
    uint8_t             *pinned_der;
    size_t               pinned_len;
    q_discover_detail_t  last_detail;
} mdns_disc_ctx_t;

static quaderno_err_t mdns_vtable_discover(void *vctx, const char *serial_hint,
                                           char *addr_out, size_t addr_cap, int timeout_ms,
                                           char *err_out, size_t err_cap) {
    mdns_disc_ctx_t *m = (mdns_disc_ctx_t *)vctx;
    if (!m) return QUADERNO_ERR_INVALID_ARG;
    m->last_detail = Q_DISC_DETAIL_NONE;
    return q_mdns_discover_ex(serial_hint, m->pinned_der, m->pinned_len, addr_out, addr_cap,
                              timeout_ms, err_out, err_cap, &m->last_detail);
}

static void mdns_vtable_destroy(void *vctx) {
    mdns_disc_ctx_t *m = (mdns_disc_ctx_t *)vctx;
    if (!m) return;
    free(m->pinned_der);
    free(m);
}

q_discover_detail_t q_mdns_last_detail(const quaderno_discovery_t *d) {
    if (!d || d->discover != mdns_vtable_discover || !d->ctx)
        return Q_DISC_DETAIL_NONE;
    return ((const mdns_disc_ctx_t *)d->ctx)->last_detail;
}

quaderno_discovery_t *quaderno_discovery_mdns_new_pinned(const uint8_t *pinned_der,
                                                         size_t pinned_len) {
    if (!pinned_der && pinned_len > 0) return NULL;
    mdns_disc_ctx_t *m = calloc(1, sizeof(*m));
    if (!m) return NULL;
    if (pinned_der && pinned_len > 0) {
        m->pinned_der = malloc(pinned_len);
        if (!m->pinned_der) {
            free(m);
            return NULL;
        }
        memcpy(m->pinned_der, pinned_der, pinned_len);
        m->pinned_len = pinned_len;
    }
    m->vtable.name = "mdns";
    m->vtable.ctx = m;
    m->vtable.discover = mdns_vtable_discover;
    m->vtable.destroy = mdns_vtable_destroy;
    return &m->vtable;
}

quaderno_discovery_t *quaderno_discovery_mdns_new(void) {
    return quaderno_discovery_mdns_new_pinned(NULL, 0);
}
