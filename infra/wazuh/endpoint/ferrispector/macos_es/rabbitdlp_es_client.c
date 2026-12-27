/* Cliente Endpoint Security de RabbitDLP para macOS.
 *
 * Solo un binario firmado con com.apple.developer.endpoint-security.client puede
 * llamar a es_new_client. `probe` informa el código de Apple y no finge un deny.
 * El bucle AUTH escribe en stdout un JSON local (con rutas) y lee ALLOW o DENY.
 * Esas rutas no salen de este proceso hacia events.jsonl: las redacta Python.
 *
 * Compilar en macOS:
 *   clang -fblocks -O2 -framework EndpointSecurity -framework Security \
 *     -o rabbitdlp-es-client rabbitdlp_es_client.c
 */
#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *result_code(es_new_client_result_t result) {
    switch (result) {
        case ES_NEW_CLIENT_RESULT_SUCCESS: return "ES_OK";
        case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED: return "ES_NOT_ENTITLED";
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED: return "ES_NOT_PERMITTED";
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED: return "ES_NOT_PRIVILEGED";
        case ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT: return "ES_INVALID_ARGUMENT";
        case ES_NEW_CLIENT_RESULT_ERR_INTERNAL: return "ES_INTERNAL";
        default: return "ES_PROBE_FAILED";
    }
}

static void json_escape(const char *input, char *output, size_t size) {
    size_t used = 0;
    if (!input) {
        output[0] = '\0';
        return;
    }
    for (; *input && used + 2 < size; input++) {
        unsigned char ch = (unsigned char)*input;
        if (ch == '"' || ch == '\\') {
            if (used + 3 >= size) break;
            output[used++] = '\\';
            output[used++] = (char)ch;
        } else if (ch < 0x20) {
            continue;
        } else {
            output[used++] = (char)ch;
        }
    }
    output[used] = '\0';
}

static const char *event_name(es_event_type_t type) {
    switch (type) {
        case ES_EVENT_TYPE_AUTH_OPEN: return "AUTH_OPEN";
        case ES_EVENT_TYPE_AUTH_CREATE: return "AUTH_CREATE";
        case ES_EVENT_TYPE_AUTH_COPYFILE: return "AUTH_COPYFILE";
        case ES_EVENT_TYPE_AUTH_CLONE: return "AUTH_CLONE";
        case ES_EVENT_TYPE_AUTH_RENAME: return "AUTH_RENAME";
        case ES_EVENT_TYPE_AUTH_TRUNCATE: return "AUTH_TRUNCATE";
        default: return "AUTH_OTHER";
    }
}

static void token_path(es_string_token_t token, char *out, size_t size) {
    size_t n = token.length < size - 1 ? token.length : size - 1;
    if (token.data && n) memcpy(out, token.data, n);
    out[n] = '\0';
}

static void join_dir_name(es_string_token_t dir, es_string_token_t name, char *out, size_t size) {
    char left[768] = {0};
    char right[256] = {0};
    token_path(dir, left, sizeof left);
    token_path(name, right, sizeof right);
    if (left[0] && right[0]) snprintf(out, size, "%s/%s", left, right);
    else if (right[0]) snprintf(out, size, "%s", right);
    else snprintf(out, size, "%s", left);
}

static int probe(void) {
    es_client_t *client = NULL;
    es_new_client_result_t result = es_new_client(&client, ^(es_client_t *c, const es_message_t *message) {
        (void)c;
        (void)message;
    });
    const char *code = result_code(result);
    int available = result == ES_NEW_CLIENT_RESULT_SUCCESS;
    printf("{\"available\":%s,\"code\":\"%s\"}\n", available ? "true" : "false", code);
    if (client) es_delete_client(client);
    return available ? 0 : 2;
}

static int respond_allow_or_deny(es_client_t *client, const es_message_t *message, int allow) {
    if (message->event_type == ES_EVENT_TYPE_AUTH_OPEN) {
        uint32_t flags = allow ? message->event.open.fflag : 0;
        return es_respond_flags_result(client, message, flags, false) == ES_RESPOND_RESULT_SUCCESS ? 0 : 1;
    }
    es_auth_result_t verdict = allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY;
    return es_respond_auth_result(client, message, verdict, false) == ES_RESPOND_RESULT_SUCCESS ? 0 : 1;
}

static int run_loop(void) {
    es_client_t *client = NULL;
    es_new_client_result_t created = es_new_client(&client, ^(es_client_t *c, const es_message_t *message) {
        if (message->action_type != ES_ACTION_TYPE_AUTH) return;
        char source[1024] = {0};
        char dest[1024] = {0};
        pid_t pid = audit_token_to_pid(message->process->audit_token);
        switch (message->event_type) {
            case ES_EVENT_TYPE_AUTH_OPEN:
                token_path(message->event.open.file->path, dest, sizeof dest);
                break;
            case ES_EVENT_TYPE_AUTH_CREATE:
                if (message->event.create.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE) {
                    token_path(message->event.create.destination.existing_file->path, dest, sizeof dest);
                } else {
                    join_dir_name(message->event.create.destination.new_path.dir->path,
                                  message->event.create.destination.new_path.filename,
                                  dest, sizeof dest);
                }
                break;
            case ES_EVENT_TYPE_AUTH_COPYFILE:
                token_path(message->event.copyfile.source->path, source, sizeof source);
                join_dir_name(message->event.copyfile.target_dir->path,
                              message->event.copyfile.target_name, dest, sizeof dest);
                break;
            case ES_EVENT_TYPE_AUTH_CLONE:
                token_path(message->event.clone.source->path, source, sizeof source);
                join_dir_name(message->event.clone.target_dir->path,
                              message->event.clone.target_name, dest, sizeof dest);
                break;
            case ES_EVENT_TYPE_AUTH_RENAME:
                token_path(message->event.rename.source->path, source, sizeof source);
                if (message->event.rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE) {
                    token_path(message->event.rename.destination.existing_file->path, dest, sizeof dest);
                } else {
                    join_dir_name(message->event.rename.destination.new_path.dir->path,
                                  message->event.rename.destination.new_path.filename,
                                  dest, sizeof dest);
                }
                break;
            case ES_EVENT_TYPE_AUTH_TRUNCATE:
                token_path(message->event.truncate.target->path, dest, sizeof dest);
                break;
            default:
                respond_allow_or_deny(c, message, 1);
                return;
        }
        char source_esc[2048];
        char dest_esc[2048];
        json_escape(source, source_esc, sizeof source_esc);
        json_escape(dest, dest_esc, sizeof dest_esc);
        printf("{\"type\":\"%s\",\"source\":\"%s\",\"dest\":\"%s\",\"pid\":%d}\n",
               event_name(message->event_type), source_esc, dest_esc, (int)pid);
        fflush(stdout);
        char line[32] = {0};
        if (!fgets(line, sizeof line, stdin)) {
            /* Sin respuesta a tiempo Apple aplica ALLOW implícito y mata al cliente. */
            respond_allow_or_deny(c, message, 1);
            return;
        }
        int allow = strncmp(line, "DENY", 4) != 0;
        respond_allow_or_deny(c, message, allow);
    });
    if (created != ES_NEW_CLIENT_RESULT_SUCCESS) {
        fprintf(stderr, "%s\n", result_code(created));
        return 2;
    }
    es_event_type_t events[] = {
        ES_EVENT_TYPE_AUTH_OPEN,
        ES_EVENT_TYPE_AUTH_CREATE,
        ES_EVENT_TYPE_AUTH_COPYFILE,
        ES_EVENT_TYPE_AUTH_CLONE,
        ES_EVENT_TYPE_AUTH_RENAME,
        ES_EVENT_TYPE_AUTH_TRUNCATE,
    };
    if (es_subscribe(client, events, sizeof events / sizeof events[0]) != ES_RETURN_SUCCESS) {
        es_delete_client(client);
        return 3;
    }
    /* El handler corre en la cola de ES; este hilo solo mantiene vivo el proceso. */
    while (1) pause();
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "probe") == 0) return probe();
    if (argc >= 2 && strcmp(argv[1], "run") == 0) return run_loop();
    fprintf(stderr, "uso: %s probe|run\n", argv[0]);
    return 64;
}
