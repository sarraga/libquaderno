/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * api_system.c — System telemetry, configs, Wi-Fi, pen buttons, certificates,
 * screenshots, diagnostics, power controls, indications, firmware, and custom apps.
 */

#include "transfer_internal.h"

#include <stdlib.h>
#include <string.h>

/* --- Telemetry & configs ------------------------------------------------------ */

quaderno_err_t quaderno_battery(quaderno_t *dev, quaderno_battery_t *out) {
    if (out) { memset(out, 0, sizeof(*out)); out->level = -1; }
    if (!dev || !out) return q_session_invalid_arg(dev, "quaderno_battery: invalid arguments");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", "/system/status/battery", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    int64_t lvl = -1;
    if (qjson_int64(j, "level", &lvl) == 0) out->level = (int)lvl;
    q_strlcpy(out->status, qjson_str(j, "status"), sizeof(out->status));
    q_strlcpy(out->health, qjson_str(j, "health"), sizeof(out->health));
    q_strlcpy(out->plugged, qjson_str(j, "plugged"), sizeof(out->plugged));
    q_strlcpy(out->pen, qjson_str(j, "pen"), sizeof(out->pen));
    q_strlcpy(out->icon_type, qjson_str(j, "icon_type"), sizeof(out->icon_type));
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_storage(quaderno_t *dev, quaderno_storage_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !out) return q_session_invalid_arg(dev, "quaderno_storage: invalid arguments");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", "/system/status/storage", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    qjson_int64(j, "capacity", &out->capacity);
    qjson_int64(j, "available", &out->available);
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_firmware_version(quaderno_t *dev, char *ver_out, size_t ver_cap,
                                         char *model_out, size_t model_cap) {
    if (!dev || (ver_out && ver_cap == 0) || (model_out && model_cap == 0))
        return q_session_invalid_arg(dev, "quaderno_firmware_version: invalid arguments");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", "/system/status/firmware_version",
                                            NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    if (ver_out && ver_cap > 0)
        rc = q_session_copy_out(dev, qjson_str(j, "value"), ver_out, ver_cap);
    if (rc == QUADERNO_OK && model_out && model_cap > 0)
        rc = q_session_copy_out(dev, qjson_str(j, "model_name"), model_out, model_cap);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_mac_address(quaderno_t *dev, char *out, size_t out_cap) {
    if (!dev || !out || out_cap == 0)
        return q_session_invalid_arg(dev, "quaderno_mac_address: invalid arguments");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", "/system/status/mac_address",
                                            NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    rc = q_session_copy_out(dev, qjson_str(j, "value"), out, out_cap);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_document_process_json(quaderno_t *dev, char **json_out) {
    return quaderno_request_json(dev, "GET", "/system/status/document_process", NULL, json_out);
}

quaderno_err_t quaderno_abort_document_process(quaderno_t *dev, const char *content_id) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/system/controls/abort_document_process");
    if (content_id) {
        qbuf_append_str(&url, "?content_id=");
        qbuf_append_url_enc(&url, content_id);
    }
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "PUT", url.data, NULL);
    qbuf_free(&url);
    return rc;
}

static const char *config_wire_key(const char *key) {
    if (strcmp(key, "use_mode") == 0) return "use_mode";
    if (strcmp(key, "annotations_permission") == 0) return "deletable";
    return "value";
}

quaderno_err_t quaderno_get_configs_json(quaderno_t *dev, int version, char **json_out) {
    const char *path = (version == 1) ? "/system/configs"
                     : (version == 2) ? "/system/configs2"
                     : "/system/configs3";
    return quaderno_request_json(dev, "GET", path, NULL, json_out);
}

quaderno_err_t quaderno_get_config(quaderno_t *dev, const char *key, char *out, size_t out_cap) {
    if (!dev || !key || !out || out_cap == 0)
        return q_session_invalid_arg(dev, "quaderno_get_config: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/system/configs/");
    qbuf_append_url_enc(&url, key);
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", url.data, NULL, &doc, &j);
    qbuf_free(&url);
    if (rc != QUADERNO_OK) return rc;
    const char *v = qjson_str(j, config_wire_key(key));
    if (!v) {
        qjson_free(doc);
        return q_session_set_error(dev, QUADERNO_ERR_PROTOCOL, 200, NULL,
                                   "config %s missing expected field", key);
    }
    rc = q_session_copy_out(dev, v, out, out_cap);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_set_config(quaderno_t *dev, const char *key, const char *value) {
    if (!dev || !key || !value)
        return q_session_invalid_arg(dev, "quaderno_set_config: invalid arguments");
    qbuf_t url, body;
    qbuf_init(&url);
    qbuf_init(&body);
    qbuf_append_str(&url, "/system/configs/");
    qbuf_append_url_enc(&url, key);
    qbuf_append_fmt(&body, "{\"%s\":", config_wire_key(key));
    qbuf_append_json_str(&body, value);
    qbuf_append_str(&body, "}");
    if (!qbuf_ok(&url) || !qbuf_ok(&body)) {
        qbuf_free(&url); qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "PUT", url.data, body.data);
    qbuf_free(&url);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_set_time(quaderno_t *dev, const char *iso8601_utc) {
    return quaderno_set_config(dev, "datetime", iso8601_utc);
}

/* --- Wi-Fi, pen buttons & certificates ---------------------------------------- */

static void parse_wifi_ap(const qjson_val_t *j, quaderno_wifi_ap_t *out) {
    memset(out, 0, sizeof(*out));
    const char *raw_ssid = qjson_str(j, "ssid");
    if (raw_ssid && quaderno_decode_ssid(raw_ssid, out->ssid, sizeof(out->ssid)) != QUADERNO_OK)
        q_strlcpy(out->ssid, raw_ssid, sizeof(out->ssid));
    q_strlcpy(out->security, qjson_str(j, "security"), sizeof(out->security));
    q_strlcpy(out->frequency_band, qjson_str(j, "frequency_band"), sizeof(out->frequency_band));
    q_strlcpy(out->rssi_level, qjson_str(j, "rssi_level"), sizeof(out->rssi_level));
    q_strlcpy(out->state, qjson_str(j, "state"), sizeof(out->state));
}

quaderno_err_t quaderno_wifi_state(quaderno_t *dev, quaderno_wifi_ap_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !out) return q_session_invalid_arg(dev, "quaderno_wifi_state: invalid arguments");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET", "/system/status/wifi_state", NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    parse_wifi_ap(j, out);
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_wifi_scan(quaderno_t *dev, quaderno_wifi_ap_list_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !out) return q_session_invalid_arg(dev, "quaderno_wifi_scan: invalid arguments");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "POST", "/system/controls/wifi_accesspoints/scan",
                                            NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    const qjson_val_t *arr = qjson_get(j, "aplist");
    size_t acount = qjson_is_arr(arr) ? qjson_arr_len(arr) : 0;
    if (acount > 0) {
        out->items = calloc(acount, sizeof(*out->items));
        if (!out->items) {
            qjson_free(doc);
            return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
        }
        out->count = acount;
        qjson_arr_iter_t it;
        qjson_arr_iter_init(arr, &it);
        const qjson_val_t *elem;
        size_t i = 0;
        while ((elem = qjson_arr_iter_next(&it)) != NULL && i < acount)
            parse_wifi_ap(elem, &out->items[i++]);
    }
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_wifi_list_json(quaderno_t *dev, char **json_out) {
    return quaderno_request_json(dev, "GET", "/system/configs/wifi_accesspoints", NULL, json_out);
}

static void add_opt_field(qbuf_t *b, const char *k, const char *v) {
    if (!v) return;
    qbuf_append_fmt(b, ",\"%s\":", k);
    qbuf_append_json_str(b, v);
}

static const char *tristate_wire_bool(quaderno_tristate_t v, int default_true) {
    if (v == QUADERNO_TRISTATE_TRUE) return "true";
    if (v == QUADERNO_TRISTATE_FALSE) return "false";
    return default_true ? "true" : "false";
}

quaderno_err_t quaderno_wifi_add(quaderno_t *dev, const quaderno_wifi_config_t *raw_cfg) {
    if (!dev || !raw_cfg) return q_session_invalid_arg(dev, "quaderno_wifi_add: invalid arguments");
    quaderno_wifi_config_t cfg;
    if (q_read_extensible_opts(raw_cfg, raw_cfg->struct_size, &cfg, sizeof(cfg)) != QUADERNO_OK) {
        return q_session_set_error(dev, QUADERNO_ERR_INVALID_ARG, 0, NULL,
                                   "invalid quaderno_wifi_config_t struct_size");
    }
    if (!cfg.ssid || !cfg.security)
        return q_session_invalid_arg(dev, "quaderno_wifi_add: ssid and security are required");

    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"ssid\":"); qbuf_append_json_str(&body, cfg.ssid);
    qbuf_append_str(&body, ",\"security\":"); qbuf_append_json_str(&body, cfg.security);
    add_opt_field(&body, "passwd", cfg.passwd);
    add_opt_field(&body, "dhcp", tristate_wire_bool(cfg.dhcp, 1));
    add_opt_field(&body, "static_address", cfg.static_address);
    add_opt_field(&body, "network_mask", cfg.network_mask);
    add_opt_field(&body, "gateway", cfg.gateway);
    add_opt_field(&body, "dns1", cfg.dns1);
    add_opt_field(&body, "dns2", cfg.dns2);
    add_opt_field(&body, "proxy", tristate_wire_bool(cfg.proxy, 0));
    add_opt_field(&body, "proxy_host", cfg.proxy_host);
    add_opt_field(&body, "proxy_port", cfg.proxy_port);
    add_opt_field(&body, "eap", cfg.eap);
    add_opt_field(&body, "eap_phase2", cfg.eap_phase2);
    add_opt_field(&body, "eap_id", cfg.eap_id);
    add_opt_field(&body, "eap_anid", cfg.eap_anid);
    add_opt_field(&body, "eap_cacert", cfg.eap_cacert);
    add_opt_field(&body, "eap_cert", cfg.eap_cert);
    qbuf_append_str(&body, "}");

    quaderno_err_t rc;
    if (!qbuf_ok(&body)) {
        rc = q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    } else {
        rc = q_session_call_empty(dev, "PUT", "/system/controls/wifi_accesspoints/register", body.data);
    }
    q_cleanse(body.data, body.cap);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_wifi_delete(quaderno_t *dev, const char *ssid, const char *security) {
    if (!dev || !ssid || !security)
        return q_session_invalid_arg(dev, "quaderno_wifi_delete: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/system/configs/wifi_accesspoints/");
    qbuf_append_url_enc(&url, ssid);
    qbuf_append_str(&url, "/");
    qbuf_append_url_enc(&url, security);
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "DELETE", url.data, NULL);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_pen_buttons_json(quaderno_t *dev, int assigning_only, int choices_only,
                                         char **json_out) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/system/configs/pen_buttons_function");
    if (assigning_only || choices_only) {
        qbuf_append_str(&url, "?");
        if (assigning_only) qbuf_append_str(&url, "assigning_only=true");
        if (assigning_only && choices_only) qbuf_append_str(&url, "&");
        if (choices_only) qbuf_append_str(&url, "choices_only=true");
    }
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = quaderno_request_json(dev, "GET", url.data, NULL, json_out);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_set_pen_buttons_json(quaderno_t *dev, const char *json) {
    if (!dev || !json)
        return q_session_invalid_arg(dev, "quaderno_set_pen_buttons_json: invalid arguments");
    return q_session_call_empty(dev, "PUT", "/system/configs/pen_buttons_function", json);
}

quaderno_err_t quaderno_certs_json(quaderno_t *dev, int client_certs, char **json_out) {
    return quaderno_request_json(dev, "GET",
                                 client_certs ? "/system/configs/certificates/client"
                                              : "/system/configs/certificates/ca",
                                 NULL, json_out);
}

quaderno_err_t quaderno_install_ca_cert(quaderno_t *dev, const char *name, const char *filename,
                                        const uint8_t *data, size_t len) {
    if (!dev || !name || !filename || !data)
        return q_session_invalid_arg(dev, "quaderno_install_ca_cert: invalid arguments");
    char *b64 = q_base64_encode(data, len);
    if (!b64) return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"name\":"); qbuf_append_json_str(&body, name);
    qbuf_append_str(&body, ",\"filename\":"); qbuf_append_json_str(&body, filename);
    qbuf_append_str(&body, ",\"file\":"); qbuf_append_json_str(&body, b64);
    qbuf_append_str(&body, "}");
    free(b64);
    if (!qbuf_ok(&body)) {
        qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "POST", "/system/configs/certificates/ca", body.data);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_install_client_cert(quaderno_t *dev, const char *name,
                                            const char *filename, const uint8_t *data, size_t len,
                                            const char *password) {
    if (!dev || !name || !filename || !data)
        return q_session_invalid_arg(dev, "quaderno_install_client_cert: invalid arguments");
    char *b64 = q_base64_encode(data, len);
    if (!b64) return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"name\":"); qbuf_append_json_str(&body, name);
    qbuf_append_str(&body, ",\"filename\":"); qbuf_append_json_str(&body, filename);
    qbuf_append_str(&body, ",\"file\":"); qbuf_append_json_str(&body, b64);
    qbuf_append_str(&body, ",\"password\":"); qbuf_append_json_str(&body, password ? password : "");
    qbuf_append_str(&body, "}");
    free(b64);
    quaderno_err_t rc;
    if (!qbuf_ok(&body)) {
        rc = q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    } else {
        rc = q_session_call_empty(dev, "POST", "/system/configs/certificates/client", body.data);
    }
    q_cleanse(body.data, body.cap);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_clear_certs(quaderno_t *dev) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    return q_session_call_empty(dev, "DELETE", "/system/configs/certificates", NULL);
}

/* --- Controls, screenshots, diagnostics, firmware, notify & custom apps ------- */

quaderno_err_t quaderno_screenshot(quaderno_t *dev, const char *fmt,
                                   quaderno_write_cb cb, void *userdata, int64_t *bytes_out) {
    int jpeg = (fmt && (strcmp(fmt, "jpeg") == 0 || strcmp(fmt, "jpg") == 0));
    const char *path = jpeg ? "/system/controls/screen_shot2?format=jpeg"
                            : "/system/controls/screen_shot";
    return q_transfer_download_stream(dev, path, -1, -1, cb, userdata, bytes_out);
}

quaderno_err_t quaderno_download_pastlog(quaderno_t *dev, quaderno_write_cb cb,
                                         void *userdata, int64_t *bytes_out) {
    return q_transfer_download_stream(dev, "/system/controls/pastlog", -1, -1,
                                      cb, userdata, bytes_out);
}

quaderno_err_t quaderno_sleep(quaderno_t *dev) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    return q_session_call_empty(dev, "PUT", "/system/controls/sleep", NULL);
}
quaderno_err_t quaderno_wake(quaderno_t *dev) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    return q_session_call_empty(dev, "PUT", "/system/controls/run", NULL);
}
quaderno_err_t quaderno_reboot(quaderno_t *dev) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    return q_session_call_empty(dev, "PUT", "/system/controls/reboot", NULL);
}
quaderno_err_t quaderno_shutdown(quaderno_t *dev) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    return q_session_call_empty(dev, "PUT", "/system/controls/shutdown", NULL);
}
quaderno_err_t quaderno_reset_configs(quaderno_t *dev) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    return q_session_call_empty(dev, "PUT", "/system/controls/reset_configs", NULL);
}
quaderno_err_t quaderno_clear_documents(quaderno_t *dev) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    return q_session_call_empty(dev, "PUT", "/system/controls/clear_documents", NULL);
}

static void build_indication_body(qbuf_t *body, const quaderno_dialog_t *d, int show_anim) {
    qbuf_init(body);
    qbuf_append_str(body, "{\"dialog_params\":{\"title\":");
    qbuf_append_json_str(body, d->title);
    qbuf_append_str(body, ",\"message\":");
    qbuf_append_json_str(body, d->message);
    qbuf_append_str(body, ",\"button_caption\":");
    qbuf_append_json_str(body, d->button_caption);
    qbuf_append_fmt(body, "},\"show_animation\":\"%s\"}", show_anim ? "true" : "false");
}

quaderno_err_t quaderno_indicate(quaderno_t *dev, const quaderno_dialog_t *dialog,
                                 int show_animation, char *id_out, size_t id_cap) {
    if (!dev || !dialog || (id_out && id_cap == 0))
        return q_session_invalid_arg(dev, "quaderno_indicate: invalid arguments");
    qbuf_t body;
    build_indication_body(&body, dialog, show_animation);
    if (!qbuf_ok(&body)) {
        qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "POST", "/system/controls/indicate",
                                            body.data, &doc, &j);
    qbuf_free(&body);
    if (rc != QUADERNO_OK) return rc;
    if (id_out && id_cap > 0)
        rc = q_session_copy_out(dev, qjson_str(j, "value"), id_out, id_cap);
    qjson_free(doc);
    return rc;
}

quaderno_err_t quaderno_update_indication(quaderno_t *dev, const char *indication_id,
                                          const quaderno_dialog_t *dialog, int show_animation) {
    if (!dev || !indication_id || !dialog)
        return q_session_invalid_arg(dev, "quaderno_update_indication: invalid arguments");
    qbuf_t url, body;
    qbuf_init(&url);
    qbuf_append_str(&url, "/system/controls/indicate/");
    qbuf_append_url_enc(&url, indication_id);
    build_indication_body(&body, dialog, show_animation);
    if (!qbuf_ok(&url) || !qbuf_ok(&body)) {
        qbuf_free(&url); qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "PUT", url.data, body.data);
    qbuf_free(&url);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_dismiss_indication(quaderno_t *dev, const char *indication_id) {
    if (!dev || !indication_id)
        return q_session_invalid_arg(dev, "quaderno_dismiss_indication: invalid arguments");
    qbuf_t url;
    qbuf_init(&url);
    qbuf_append_str(&url, "/system/controls/indicate/");
    qbuf_append_url_enc(&url, indication_id);
    if (!qbuf_ok(&url)) {
        qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "DELETE", url.data, NULL);
    qbuf_free(&url);
    return rc;
}

quaderno_err_t quaderno_firmware_precheck(quaderno_t *dev, quaderno_firmware_precheck_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !out)
        return q_session_invalid_arg(dev, "quaderno_firmware_precheck: invalid arguments");
    qjson_doc_t *doc = NULL;
    const qjson_val_t *j = NULL;
    quaderno_err_t rc = q_session_call_json(dev, "GET",
                                            "/system/controls/update_firmware/precheck",
                                            NULL, &doc, &j);
    if (rc != QUADERNO_OK) return rc;
    const char *bat = qjson_str(j, "battery");
    const char *img = qjson_str(j, "image_file");
    out->battery_ok = (bat && strcmp(bat, "ok") == 0) ? 1 : 0;
    out->image_file_ok = (img && strcmp(img, "ok") == 0) ? 1 : 0;
    qjson_free(doc);
    return QUADERNO_OK;
}

quaderno_err_t quaderno_upload_firmware(quaderno_t *dev, const char *pkg_path,
                                        quaderno_upload_result_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!dev || !pkg_path)
        return q_session_invalid_arg(dev, "quaderno_upload_firmware: invalid arguments");
    FILE *f = NULL;
    int64_t sz = 0;
    if (q_transfer_open_file(pkg_path, &f, &sz) != 0)
        return q_session_set_error(dev, QUADERNO_ERR_IO, 0, NULL, "cannot open %s", pkg_path);
    quaderno_err_t rc = q_transfer_send_chunked_multipart(dev,
                                                          "/system/controls/update_firmware/file",
                                                          "FwUpdater.pkg", NULL, sz,
                                                          q_transfer_file_read_cb, f, f, out);
    fclose(f);
    return rc;
}

quaderno_err_t quaderno_start_firmware_update(quaderno_t *dev) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    return q_session_call_empty(dev, "PUT", "/system/controls/update_firmware", NULL);
}

quaderno_err_t quaderno_notify_login_result(quaderno_t *dev, int success) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    return q_session_call_empty(dev, "PUT", "/notify/login_result",
                                success ? "{\"value\":\"success\"}" : "{\"value\":\"failure\"}");
}

quaderno_err_t quaderno_notify_logout_result(quaderno_t *dev, int success) {
    if (!dev) return QUADERNO_ERR_INVALID_ARG;
    return q_session_call_empty(dev, "PUT", "/notify/logout_result",
                                success ? "{\"value\":\"success\"}" : "{\"value\":\"failure\"}");
}

quaderno_err_t quaderno_notify_force_assigned(quaderno_t *dev, const char *value) {
    if (!dev || !value)
        return q_session_invalid_arg(dev, "quaderno_notify_force_assigned: invalid arguments");
    qbuf_t body;
    qbuf_init(&body);
    qbuf_append_str(&body, "{\"value\":");
    qbuf_append_json_str(&body, value);
    qbuf_append_str(&body, "}");
    if (!qbuf_ok(&body)) {
        qbuf_free(&body);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }
    quaderno_err_t rc = q_session_call_empty(dev, "PUT", "/notify/force_assigned", body.data);
    qbuf_free(&body);
    return rc;
}

quaderno_err_t quaderno_install_custom_app(quaderno_t *dev, const char *pkg_path,
                                           const char *application_id, const char *signature,
                                           const char *encrypted_key_crypto, const char *iv) {
    if (!dev || !pkg_path || !application_id || !signature || !encrypted_key_crypto || !iv)
        return q_session_invalid_arg(dev, "quaderno_install_custom_app: invalid arguments");
    uint8_t *raw = NULL;
    size_t len = 0;
    if (q_read_file_all(pkg_path, &raw, &len) != 0)
        return q_session_set_error(dev, QUADERNO_ERR_IO, 0, NULL, "cannot open %s", pkg_path);

    char boundary[37];
    if (q_crypto_uuid4(boundary) != 0) {
        free(raw);
        return q_session_set_error(dev, QUADERNO_ERR_CRYPTO, 0, NULL, "multipart boundary RNG failed");
    }
    qbuf_t body, ctype, url;
    qbuf_init(&body); qbuf_init(&ctype); qbuf_init(&url);
    qbuf_append_fmt(&ctype, "multipart/form-data; boundary=%s", boundary);
    qbuf_append_fmt(&body,
                    "--%s\r\n"
                    "Content-Disposition: form-data; name=\"file\"; filename=\"app.pkg\"\r\n"
                    "Content-Type: application/octet-stream\r\n\r\n", boundary);
    qbuf_append(&body, raw, len);
    qbuf_append_fmt(&body, "\r\n--%s--\r\n", boundary);
    free(raw);

    qbuf_append_str(&url, "/custom_apps/install?application_id=");
    qbuf_append_url_enc(&url, application_id);
    qbuf_append_str(&url, "&signature="); qbuf_append_url_enc(&url, signature);
    qbuf_append_str(&url, "&encrypted_key_crypto="); qbuf_append_url_enc(&url, encrypted_key_crypto);
    qbuf_append_str(&url, "&iv="); qbuf_append_url_enc(&url, iv);

    if (!qbuf_ok(&body) || !qbuf_ok(&ctype) || !qbuf_ok(&url)) {
        qbuf_free(&body); qbuf_free(&ctype); qbuf_free(&url);
        return q_session_set_error(dev, QUADERNO_ERR_NOMEM, 0, NULL, "out of memory");
    }

    qhttp_resp_t r;
    memset(&r, 0, sizeof(r));
    quaderno_err_t rc = q_session_call_raw(dev, "POST", url.data, ctype.data, body.data, body.len,
                                           NULL, NULL, NULL, &r);
    qhttp_resp_free(&r);
    qbuf_free(&body);
    qbuf_free(&ctype);
    qbuf_free(&url);
    return rc;
}
