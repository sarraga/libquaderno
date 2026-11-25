/*
 * quaderno.h — Public C11 ABI for the Fujitsu QUADERNO (Sony DPT) Web API v2.1.
 *
 * Protocol target: QUADERNO Web API v2.1 (firmware 2.2.09.11030FP).
 * Thread safety: one quaderno_t handle per thread (or externally synchronized).
 */

#ifndef QUADERNO_H
#define QUADERNO_H

#include "quaderno_transport.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LIBQUADERNO_VERSION "0.1.0"

/* --- Error codes --------------------------------------------------------------- */

typedef enum quaderno_err {
    QUADERNO_OK               = 0,
    QUADERNO_ERR_INVALID_ARG  = -1,
    QUADERNO_ERR_NOMEM        = -2,
    QUADERNO_ERR_IO           = -3,  /* Local file or OS I/O error */
    QUADERNO_ERR_UNREACHABLE  = -4,  /* Device not found / network error */
    QUADERNO_ERR_CERT         = -5,  /* TLS certificate pin mismatch */
    QUADERNO_ERR_AUTH         = -6,  /* Missing key, login rejected, HTTP 401/403 */
    QUADERNO_ERR_PAIRING      = -7,  /* Pairing handshake error */
    QUADERNO_ERR_WRONG_PIN    = -8,  /* HTTP 403 / 40301 during pairing */
    QUADERNO_ERR_HTTP         = -9,  /* Other HTTP 4xx/5xx from device */
    QUADERNO_ERR_NOT_FOUND    = -10, /* HTTP 404 */
    QUADERNO_ERR_LOCKED       = -11, /* HTTP 423 (42300: open in viewer) */
    QUADERNO_ERR_STORAGE_FULL = -12, /* HTTP 507 (50700/50701) */
    QUADERNO_ERR_PROTOCOL     = -13, /* Malformed JSON or unexpected wire shape */
    QUADERNO_ERR_CRYPTO       = -14  /* OpenSSL crypto failure */
} quaderno_err_t;

typedef struct quaderno_error {
    quaderno_err_t code;
    int            http_status;      /* 0 if not an HTTP error */
    char           device_code[16];  /* 5-digit firmware error_code, e.g. "40007" */
    char           message[256];
} quaderno_error_t;

/* --- Streaming callbacks ------------------------------------------------------- */

/* Write downloaded bytes; return number of bytes consumed (< len aborts). */
typedef size_t (*quaderno_write_cb)(const void *data, size_t len, void *userdata);

/* Read bytes to upload; return bytes read (0 = EOF), or -1 on error. */
typedef quaderno_ssize_t (*quaderno_read_cb)(void *buf, size_t len, void *userdata);

/* Read the 8-digit pairing PIN shown on the QUADERNO screen into pin_out.
 * Return 0 on success, non-zero to abort pairing. */
typedef int (*quaderno_pin_cb)(char *pin_out, size_t pin_cap, void *userdata);

/* --- Protocol data models ------------------------------------------------------ */

typedef struct quaderno_entry {
    char   *id;
    char   *name;
    char   *path;
    char   *type;           /* "document" or "folder" */
    char   *parent_id;
    char   *ext_id;
    char   *title;
    char   *author;
    char   *document_type;  /* "normal" or "note" */
    char   *revision;
    char   *file_hash;
    char   *created_date;
    char   *modified_date;
    char   *reading_date;
    int64_t file_size;      /* -1 if absent */
    int     total_pages;    /* -1 if absent */
    int     current_page;   /* -1 if absent */
} quaderno_entry_t;

typedef struct quaderno_entry_list {
    quaderno_entry_t *items;
    size_t            count;
    size_t            total_count;
} quaderno_entry_list_t;

typedef struct quaderno_upload_result {
    int     completed;      /* 1 if device reported "yes" */
    int64_t current_bytes;
    int64_t received_bytes;
    char    file_revision[128];
} quaderno_upload_result_t;

typedef struct quaderno_device_info {
    char model_name[64];
    char serial_number[64];
    char sku_code[32];
    char device_color[32];
} quaderno_device_info_t;

typedef struct quaderno_battery {
    int  level;             /* 0..100, or -1 if absent */
    char status[32];
    char health[32];
    char plugged[32];
    char pen[32];
    char icon_type[32];
} quaderno_battery_t;

typedef struct quaderno_storage {
    int64_t capacity;
    int64_t available;
} quaderno_storage_t;

typedef struct quaderno_view_pane {
    char *entry_id;
    char *entry_path;
    char *ext_id;
    char *title;
    char *display_mode;     /* "single", "two_page_spread", "thumbnail" */
    char *position;         /* "left", "right" */
    int   current_page;
    int   total_pages;
} quaderno_view_pane_t;

typedef struct quaderno_viewing {
    char                 orientation[32]; /* "portlait" or "landscape" */
    char                 view_mode[32];   /* "single" or "double" */
    quaderno_view_pane_t *views;
    size_t               count;
} quaderno_viewing_t;

typedef struct quaderno_template {
    char *id;
    char *name;
    char *created_date;
    int   is_modifiable;
} quaderno_template_t;

typedef struct quaderno_template_list {
    quaderno_template_t *items;
    size_t               count;
} quaderno_template_list_t;

typedef struct quaderno_wifi_ap {
    char ssid[128];
    char security[32];       /* "nonsec", "psk", "eap" */
    char frequency_band[16]; /* "2.4ghz", "5ghz" */
    char rssi_level[16];
    char state[32];          /* "connected", "connecting", "disabled", "none", "saved" */
} quaderno_wifi_ap_t;

typedef struct quaderno_wifi_ap_list {
    quaderno_wifi_ap_t *items;
    size_t              count;
} quaderno_wifi_ap_list_t;

typedef struct quaderno_wifi_config {
    const char *ssid;
    const char *security;    /* "nonsec", "psk", "eap" */
    const char *passwd;      /* optional */
    const char *dhcp;        /* "true" or "false" (default "true") */
    const char *static_address;
    const char *network_mask;
    const char *gateway;
    const char *dns1;
    const char *dns2;
    const char *proxy;       /* "true" or "false" (default "false") */
    const char *proxy_host;
    const char *proxy_port;
    const char *eap;         /* "peap" or "tls" */
    const char *eap_phase2;  /* "none", "pap", "mschap", "mschapv2", "gtc" */
    const char *eap_id;
    const char *eap_anid;
    const char *eap_cacert;
    const char *eap_cert;
} quaderno_wifi_config_t;

typedef struct quaderno_firmware_precheck {
    char battery[16];        /* "ok" or "ng" */
    char image_file[16];     /* "ok" or "ng" */
} quaderno_firmware_precheck_t;

typedef struct quaderno_dialog {
    const char *title;
    const char *message;
    const char *button_caption;
} quaderno_dialog_t;

typedef struct quaderno_confirm_dialog {
    const char *title;
    const char *message;
    const char *positive_button_caption;
    const char *negative_button_caption;
} quaderno_confirm_dialog_t;

typedef struct quaderno_search_opts {
    const char *target;           /* "document_meta" (default), "document_body", "annotation_pattern" */
    const char *entry_type;       /* "all" (default), "documents", "notes" */
    const char *annotation_type;  /* "all", "highlights", "handwritings" (for annotation_pattern) */
    const char *origin_folder_id; /* optional subtree restriction */
    const char *order_type;       /* optional, e.g. "reading_date_desc" */
    const char *fields;           /* optional comma-separated field list */
    size_t      limit;            /* 0 = unlimited (fetches all pages) */
    int         use_v2;           /* 0 = /documents, 1 = /documents2 */
} quaderno_search_opts_t;

/* --- Session lifecycle --------------------------------------------------------- */

typedef struct quaderno_session quaderno_t;

typedef struct quaderno_options {
    const char           *addr;            /* Explicit host/IP, or NULL to discover */
    quaderno_conn_mode_t  conn_mode;       /* AUTO / USB / MDNS / DIRECT */
    const char           *config_dir;      /* NULL = OS default ($QUADERNO_CONFIG / ~/.config/quaderno) */
    const char           *client_id;       /* Optional override instead of loading config_dir */
    const char           *private_key_pem; /* Optional override */
    const uint8_t        *pinned_cert_der; /* Optional override */
    size_t                pinned_cert_len;
    const char           *serial_hint;     /* Optional serial for multi-device USB disambiguation */
    int                   timeout_ms;      /* Default 60000 ms if <= 0 */
    quaderno_transport_t *transport;       /* Optional custom transport (ownership transferred) */
} quaderno_options_t;

/* Create a session handle. Does not perform network I/O until authenticate/calls. */
quaderno_t *quaderno_new(const quaderno_options_t *opts, quaderno_error_t *err);

/* Convenience: discover (if addr==NULL), load credentials, create handle, and authenticate. */
quaderno_t *quaderno_connect(const quaderno_options_t *opts, quaderno_error_t *err);

/* Close connection and free handle (and its transport). */
void quaderno_free(quaderno_t *dev);

/* Return the last error recorded on this handle. */
const quaderno_error_t *quaderno_last_error(const quaderno_t *dev);

/* Return the resolved device address (e.g. "fe80::...%en8"). */
const char *quaderno_addr(const quaderno_t *dev);

/* --- Authentication & pairing -------------------------------------------------- */

/* Perform GET /auth/nonce/{client_id} + RSA-SHA256 sign + PUT /auth. */
quaderno_err_t quaderno_authenticate(quaderno_t *dev);

/* Pair with a device on HTTP port 8080, returning newly generated credentials
 * and the device's X.509 DER certificate (caller frees out strings/buffers).
 * If transport is NULL, uses OpenSSL TCP transport. */
quaderno_err_t quaderno_register(const char *addr, quaderno_pin_cb pin_cb, void *pin_ud,
                                 quaderno_transport_t *transport,
                                 char **client_id_out, char **private_key_pem_out,
                                 char **public_key_pem_out,
                                 uint8_t **cert_der_out, size_t *cert_der_len_out,
                                 quaderno_error_t *err);

/* High-level pairing: discovers device if addr==NULL, runs quaderno_register(),
 * saves credentials into config_dir (refusing overwrite unless force!=0). */
quaderno_err_t quaderno_pair(const quaderno_options_t *opts, quaderno_pin_cb pin_cb,
                             void *pin_ud, int force, quaderno_error_t *err);

/* Pre-auth port 8080 info endpoints */
quaderno_err_t quaderno_device_info(quaderno_t *dev, quaderno_device_info_t *out);
quaderno_err_t quaderno_serial_number(quaderno_t *dev, char *out, size_t out_cap);

/* --- Version & keep-alive ------------------------------------------------------ */

quaderno_err_t quaderno_ping(quaderno_t *dev);
quaderno_err_t quaderno_api_version(quaderno_t *dev, char *out, size_t out_cap);

/* --- Lookup, listing & search -------------------------------------------------- */

quaderno_err_t quaderno_resolve(quaderno_t *dev, const char *path, int use_v2,
                                quaderno_entry_t *out);
quaderno_err_t quaderno_resolve_ext_id(quaderno_t *dev, const char *ext_id,
                                       quaderno_entry_t *out);
quaderno_err_t quaderno_get_document(quaderno_t *dev, const char *doc_id, int use_v2,
                                     quaderno_entry_t *out);
quaderno_err_t quaderno_get_folder(quaderno_t *dev, const char *folder_id, int use_v2,
                                   quaderno_entry_t *out);
quaderno_err_t quaderno_list_folder(quaderno_t *dev, const char *folder_id, int use_v2,
                                    const char *order_type, const char *fields,
                                    quaderno_entry_list_t *out);
quaderno_err_t quaderno_search(quaderno_t *dev, const char *keyword,
                               const quaderno_search_opts_t *opts,
                               quaderno_entry_list_t *out);

/* --- Documents & folders CRUD, transfer, annotations & attributes -------------- */

quaderno_err_t quaderno_download(quaderno_t *dev, const char *doc_id,
                                 int64_t range_start, int64_t range_end, /* -1 = omitted */
                                 quaderno_write_cb cb, void *userdata, int64_t *bytes_out);

quaderno_err_t quaderno_upload_stream(quaderno_t *dev, const char *parent_folder_id,
                                      const char *file_name, const char *ext_id,
                                      int64_t total_bytes, quaderno_read_cb cb, void *userdata,
                                      char *doc_id_out, size_t doc_id_cap);

quaderno_err_t quaderno_upload_file(quaderno_t *dev, const char *parent_folder_id,
                                    const char *file_name, const char *ext_id,
                                    const char *local_path,
                                    char *doc_id_out, size_t doc_id_cap);

quaderno_err_t quaderno_replace_file(quaderno_t *dev, const char *doc_id,
                                     const char *local_path, const char *target_revision,
                                     const char *file_hash, quaderno_upload_result_t *out);

quaderno_err_t quaderno_update_document(quaderno_t *dev, const char *doc_id,
                                        const char *file_name, const char *parent_folder_id,
                                        const char *ext_id);

quaderno_err_t quaderno_copy_document(quaderno_t *dev, const char *doc_id,
                                      const char *parent_folder_id, const char *file_name,
                                      char *new_doc_id_out, size_t new_doc_id_cap);

quaderno_err_t quaderno_delete_document(quaderno_t *dev, const char *doc_id,
                                        const char *target_revision);

quaderno_err_t quaderno_create_folder(quaderno_t *dev, const char *parent_folder_id,
                                      const char *folder_name, const char *ext_id,
                                      char *folder_id_out, size_t folder_id_cap);

quaderno_err_t quaderno_update_folder(quaderno_t *dev, const char *folder_id,
                                      const char *folder_name, const char *parent_folder_id,
                                      const char *ext_id);

quaderno_err_t quaderno_delete_folder(quaderno_t *dev, const char *folder_id, int force);

quaderno_err_t quaderno_download_annotation(quaderno_t *dev, const char *doc_id, int page,
                                            quaderno_write_cb cb, void *userdata,
                                            int64_t *bytes_out);

quaderno_err_t quaderno_get_attribute_json(quaderno_t *dev, const char *doc_id, char **json_out);
quaderno_err_t quaderno_set_attribute_json(quaderno_t *dev, const char *doc_id, const char *json);
quaderno_err_t quaderno_delete_attribute(quaderno_t *dev, const char *doc_id);

/* --- Viewer & note templates --------------------------------------------------- */

quaderno_err_t quaderno_open(quaderno_t *dev, const char *doc_id, int page /* <=0: last page */);
quaderno_err_t quaderno_open_confirm(quaderno_t *dev, const char *doc_id, int page,
                                     const quaderno_confirm_dialog_t *dialog);
quaderno_err_t quaderno_show_documents_view(quaderno_t *dev, const char *view_type,
                                            const char *order_type);
quaderno_err_t quaderno_show_folder_view(quaderno_t *dev, const char *folder_id,
                                         const char *view_type, const char *order_type);
quaderno_err_t quaderno_current_viewing(quaderno_t *dev, quaderno_viewing_t *out);
quaderno_err_t quaderno_preset_marks(quaderno_t *dev, char ***marks_out, size_t *count_out);

quaderno_err_t quaderno_list_templates(quaderno_t *dev, quaderno_template_list_t *out);
quaderno_err_t quaderno_get_template(quaderno_t *dev, const char *template_id,
                                     quaderno_template_t *out);
quaderno_err_t quaderno_upload_template(quaderno_t *dev, const char *template_name,
                                        const char *local_pdf_path,
                                        char *template_id_out, size_t template_id_cap);
quaderno_err_t quaderno_rename_template(quaderno_t *dev, const char *template_id,
                                        const char *new_name);
quaderno_err_t quaderno_delete_template(quaderno_t *dev, const char *template_id);

/* --- System status, settings, Wi-Fi, pen buttons & certs ----------------------- */

quaderno_err_t quaderno_battery(quaderno_t *dev, quaderno_battery_t *out);
quaderno_err_t quaderno_storage(quaderno_t *dev, quaderno_storage_t *out);
quaderno_err_t quaderno_firmware_version(quaderno_t *dev, char *ver_out, size_t ver_cap,
                                         char *model_out, size_t model_cap);
quaderno_err_t quaderno_mac_address(quaderno_t *dev, char *out, size_t out_cap);
quaderno_err_t quaderno_document_process_json(quaderno_t *dev, char **json_out);
quaderno_err_t quaderno_abort_document_process(quaderno_t *dev, const char *content_id);

quaderno_err_t quaderno_get_configs_json(quaderno_t *dev, int version /* 1, 2, or 3 */,
                                         char **json_out);
quaderno_err_t quaderno_get_config(quaderno_t *dev, const char *key, char *out, size_t out_cap);
quaderno_err_t quaderno_set_config(quaderno_t *dev, const char *key, const char *value);
quaderno_err_t quaderno_set_time(quaderno_t *dev, const char *iso8601_utc);

quaderno_err_t quaderno_wifi_state(quaderno_t *dev, quaderno_wifi_ap_t *out);
quaderno_err_t quaderno_wifi_scan(quaderno_t *dev, quaderno_wifi_ap_list_t *out);
quaderno_err_t quaderno_wifi_list_json(quaderno_t *dev, char **json_out);
quaderno_err_t quaderno_wifi_add(quaderno_t *dev, const quaderno_wifi_config_t *cfg);
quaderno_err_t quaderno_wifi_delete(quaderno_t *dev, const char *ssid, const char *security);

quaderno_err_t quaderno_pen_buttons_json(quaderno_t *dev, int assigning_only, int choices_only,
                                         char **json_out);
quaderno_err_t quaderno_set_pen_buttons_json(quaderno_t *dev, const char *json);

quaderno_err_t quaderno_certs_json(quaderno_t *dev, int client_certs, char **json_out);
quaderno_err_t quaderno_install_ca_cert(quaderno_t *dev, const char *name, const char *filename,
                                        const uint8_t *data, size_t len);
quaderno_err_t quaderno_install_client_cert(quaderno_t *dev, const char *name,
                                            const char *filename, const uint8_t *data, size_t len,
                                            const char *password);
quaderno_err_t quaderno_clear_certs(quaderno_t *dev);

/* --- Controls, screenshots, diagnostics, firmware & misc ----------------------- */

quaderno_err_t quaderno_screenshot(quaderno_t *dev, const char *fmt /* "png"|"jpeg"|NULL */,
                                   quaderno_write_cb cb, void *userdata, int64_t *bytes_out);
quaderno_err_t quaderno_download_pastlog(quaderno_t *dev, quaderno_write_cb cb,
                                         void *userdata, int64_t *bytes_out);
quaderno_err_t quaderno_sleep(quaderno_t *dev);
quaderno_err_t quaderno_wake(quaderno_t *dev);
quaderno_err_t quaderno_reboot(quaderno_t *dev);
quaderno_err_t quaderno_shutdown(quaderno_t *dev);
quaderno_err_t quaderno_reset_configs(quaderno_t *dev);
quaderno_err_t quaderno_clear_documents(quaderno_t *dev);

quaderno_err_t quaderno_indicate(quaderno_t *dev, const quaderno_dialog_t *dialog,
                                 int show_animation, char *id_out, size_t id_cap);
quaderno_err_t quaderno_update_indication(quaderno_t *dev, const char *indication_id,
                                          const quaderno_dialog_t *dialog, int show_animation);
quaderno_err_t quaderno_dismiss_indication(quaderno_t *dev, const char *indication_id);

quaderno_err_t quaderno_firmware_precheck(quaderno_t *dev, quaderno_firmware_precheck_t *out);
quaderno_err_t quaderno_upload_firmware(quaderno_t *dev, const char *pkg_path,
                                        quaderno_upload_result_t *out);
quaderno_err_t quaderno_start_firmware_update(quaderno_t *dev);

quaderno_err_t quaderno_notify_login_result(quaderno_t *dev, int success);
quaderno_err_t quaderno_notify_logout_result(quaderno_t *dev, int success);
quaderno_err_t quaderno_notify_force_assigned(quaderno_t *dev, const char *value);
quaderno_err_t quaderno_install_custom_app(quaderno_t *dev, const char *pkg_path,
                                           const char *application_id, const char *signature,
                                           const char *encrypted_key_crypto, const char *iv);

/* Low-level escape hatch: send any JSON request and get raw JSON response (caller frees). */
quaderno_err_t quaderno_request_json(quaderno_t *dev, const char *method, const char *path,
                                     const char *json_body, char **json_out);

/* --- Memory cleanup helpers ---------------------------------------------------- */

void quaderno_entry_free(quaderno_entry_t *e);
void quaderno_entry_list_free(quaderno_entry_list_t *list);
void quaderno_viewing_free(quaderno_viewing_t *v);
void quaderno_template_free(quaderno_template_t *t);
void quaderno_template_list_free(quaderno_template_list_t *list);
void quaderno_wifi_ap_list_free(quaderno_wifi_ap_list_t *list);
void quaderno_string_list_free(char **items, size_t count);
void quaderno_free_mem(void *ptr);

#ifdef __cplusplus
}
#endif

#endif /* QUADERNO_H */
