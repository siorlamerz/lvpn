#!/usr/bin/env bash
#
# Разворачивает lvpn: сервер на удалённой машине по SSH и клиент здесь же.
#
# Скрипт различает два случая. Если на сервере ещё ничего нет - ставит его
# целиком. Если сервер уже работает - не трогает его, а просто выписывает
# нового клиента через сокет управления: переустановка сменила бы ключ
# сервера и отключила всех, кто уже подключён.
#
# Запускать из корня репозитория.

set -euo pipefail

# ── Значения по умолчанию ────────────────────────────────────────────────

SSH_USER=root
SSH_PORT=22
VPN_PORT=443
SUBNET=10.9.0.0/24
MTU=1200                # держится в согласии с server.DefaultMTU, см. deploy_test.go
SERVER_ADDR=""          # адрес сервера внутри туннеля, по умолчанию первый в подсети
CLIENT_NAME="$(hostname -s 2>/dev/null || hostname)"
SNI=""
FULL_TUNNEL=0
CLIENT_SERVICE=0
USE_PASSWORD=0
REINSTALL=0
IDENTITY=""
DNS='"1.1.1.1"'

REMOTE_HOST=""
WORKDIR=""

REMOTE_BIN_DIR=/usr/local/bin
REMOTE_CONF_DIR=/etc/lvpn
LOCAL_CONF_DIR=/etc/lvpn

# ── Вывод ────────────────────────────────────────────────────────────────

if [[ -t 1 ]]; then
    C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'
    C_RED=$'\033[31m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_BLUE=$'\033[34m'
else
    C_RESET=""; C_BOLD=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""
fi

step() { printf '\n%s==>%s %s%s%s\n' "$C_BLUE" "$C_RESET" "$C_BOLD" "$*" "$C_RESET"; }
info() { printf '    %s\n' "$*"; }
ok()   { printf '    %s✓%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '    %s!%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
die()  { printf '\n%sОшибка:%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Использование: ./deploy.sh -H <адрес сервера> [опции]

Обязательное:
  -H, --host HOST        адрес или имя сервера

Подключение по SSH:
  -u, --user USER        пользователь (по умолчанию root)
  -p, --password         спросить пароль (иначе используется ключ SSH)
  -i, --identity FILE    файл приватного ключа SSH
      --ssh-port PORT    порт SSH (по умолчанию 22)

Параметры туннеля:
      --port PORT        порт VPN, UDP (по умолчанию 443)
      --subnet CIDR      подсеть туннеля (по умолчанию 10.9.0.0/24)
      --mtu N            MTU туннеля (по умолчанию 1200)
      --sni NAME         имя для ClientHello и сертификата.
                         Обязательно при подключении по IP: без него
                         ClientHello уйдёт без SNI и будет выделяться
      --name NAME        имя этого клиента в списках (по умолчанию имя хоста)
      --dns "A,B"        резолверы для клиентов (по умолчанию 1.1.1.1)

Клиент:
      --full-tunnel      завернуть в туннель весь трафик
      --client-service   поставить клиента службой systemd с автозапуском

Прочее:
      --reinstall        переустановить сервер, сменив его ключ
                         (все существующие клиенты перестанут подключаться)
  -h, --help             эта справка

Примеры:
  ./deploy.sh -H 2.26.0.149 -p --sni cdn.example.com --full-tunnel
  ./deploy.sh -H 2.26.0.149 -i ~/.ssh/id_ed25519 --full-tunnel
  ./deploy.sh -H cdn.example.com --sni cdn.example.com --client-service
EOF
}

# ── Разбор аргументов ────────────────────────────────────────────────────

while [[ $# -gt 0 ]]; do
    case "$1" in
        -H|--host)        REMOTE_HOST="${2:-}"; shift 2 ;;
        -u|--user)        SSH_USER="${2:-}"; shift 2 ;;
        -p|--password)    USE_PASSWORD=1; shift ;;
        -i|--identity)    IDENTITY="${2:-}"; shift 2 ;;
        --ssh-port)       SSH_PORT="${2:-}"; shift 2 ;;
        --port)           VPN_PORT="${2:-}"; shift 2 ;;
        --subnet)         SUBNET="${2:-}"; shift 2 ;;
        --mtu)            MTU="${2:-}"; shift 2 ;;
        --sni)            SNI="${2:-}"; shift 2 ;;
        --name)           CLIENT_NAME="${2:-}"; shift 2 ;;
        --dns)            DNS="$(printf '"%s"' "${2//,/\",\"}")"; shift 2 ;;
        --full-tunnel)    FULL_TUNNEL=1; shift ;;
        --client-service) CLIENT_SERVICE=1; shift ;;
        --reinstall)      REINSTALL=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *)                die "неизвестный аргумент: $1 (см. --help)" ;;
    esac
done

[[ -n "$REMOTE_HOST" ]] || { usage >&2; die "не указан адрес сервера (-H)"; }

# ── Временный каталог ────────────────────────────────────────────────────
# Здесь лежат приватные ключи, поэтому umask строгий, а очистка - по выходу
# из скрипта при любом исходе.

umask 077
WORKDIR="$(mktemp -d)"
cleanup() { [[ -n "$WORKDIR" && -d "$WORKDIR" ]] && rm -rf "$WORKDIR"; }
trap cleanup EXIT

# ── Обёртки SSH ──────────────────────────────────────────────────────────

SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 -p "$SSH_PORT")
SCP_OPTS=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 -P "$SSH_PORT")

if [[ -n "$IDENTITY" ]]; then
    [[ -r "$IDENTITY" ]] || die "файл ключа $IDENTITY недоступен для чтения"
    # IdentitiesOnly отсекает ключи из агента: иначе сервер может исчерпать
    # лимит попыток на чужих ключах, не дойдя до указанного.
    SSH_OPTS+=(-i "$IDENTITY" -o IdentitiesOnly=yes)
    SCP_OPTS+=(-i "$IDENTITY" -o IdentitiesOnly=yes)
fi

ssh_run() {
    if (( USE_PASSWORD )); then
        SSHPASS="$SSH_PASSWORD" sshpass -e ssh "${SSH_OPTS[@]}" "$SSH_USER@$REMOTE_HOST" "$@"
    else
        ssh "${SSH_OPTS[@]}" "$SSH_USER@$REMOTE_HOST" "$@"
    fi
}

scp_to() {
    local dest="${*: -1}"
    local files=("${@:1:$#-1}")
    if (( USE_PASSWORD )); then
        SSHPASS="$SSH_PASSWORD" sshpass -e scp "${SCP_OPTS[@]}" "${files[@]}" "$SSH_USER@$REMOTE_HOST:$dest"
    else
        scp "${SCP_OPTS[@]}" "${files[@]}" "$SSH_USER@$REMOTE_HOST:$dest"
    fi
}

# ── Проверка окружения ───────────────────────────────────────────────────

need() { command -v "$1" >/dev/null 2>&1 || die "не найдена команда $1${2:+ ($2)}"; }

# is_ip сообщает, что строка - литеральный IP-адрес, а не доменное имя.
is_ip() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$1" == *:* ]]
}

# resolve_sni решает, какое имя уйдёт в ClientHello и в сертификат.
#
# Подставлять сюда адрес сервера нельзя: IP в SNI не встречается у
# настоящих клиентов и работает как примета, а не как маскировка.
# Отсюда три случая, и в каждом делаем разное.
resolve_sni() {
    if [[ -n "$SNI" ]]; then
        # Имя задали явно: оно уходит и в сертификат, и в ClientHello.
        TLS_NAME="$SNI"
        CLIENT_SNI="$SNI"

        # Слово vpn в имени сводит маскировку на нет: SNI едет в ClientHello
        # открытым текстом, и поиск по ключевым словам ловит его первым делом.
        if [[ "${SNI,,}" == *vpn* || "${SNI,,}" == *proxy* || "${SNI,,}" == *tunnel* ]]; then
            warn "имя $SNI содержит говорящее слово и сводит маскировку на нет"
            info "SNI виден любому DPI открытым текстом; возьмите обычное имя"
        fi
        return
    fi

    if ! is_ip "$REMOTE_HOST"; then
        # Подключение по доменному имени: клиент выведет SNI из адреса сам,
        # поэтому в его конфигурации поле остаётся пустым.
        TLS_NAME="$REMOTE_HOST"
        CLIENT_SNI=""
        return
    fi

    # Подключение по IP без указанного имени: ClientHello уйдёт без SNI.
    # Придумывать чужой домен за пользователя мы не станем, это его выбор.
    TLS_NAME="localhost"
    CLIENT_SNI=""
    warn "подключение по IP без --sni: ClientHello уйдёт без SNI, что выделяет трафик"
    info "задайте --sni <имя>, чтобы рукопожатие выглядело как обычный HTTP/3"
}

# ssh_failure_hint переводит типовые отказы ssh в конкретное действие.
ssh_failure_hint() {
    local out="$1"
    printf '\n%sВероятная причина:%s\n' "$C_BOLD" "$C_RESET" >&2

    case "$out" in
        *"Permission denied"*"publickey"*)
            if (( USE_PASSWORD )); then
                warn "сервер не принимает пароль для пользователя $SSH_USER"
                info "в /etc/ssh/sshd_config на сервере проверьте:"
                info "  PasswordAuthentication yes"
                info "  PermitRootLogin yes        (если заходите под root)"
                info "после правки: systemctl reload sshd"
            else
                warn "ключ SSH не подошёл, а пароль не запрашивался"
                info "добавьте -p, чтобы ввести пароль, либо -i <файл ключа>"
            fi
            ;;
        *"Permission denied"*)
            warn "неверный пароль или пользователь"
            ;;
        *"Host key verification failed"*|*"REMOTE HOST IDENTIFICATION HAS CHANGED"*)
            warn "ключ хоста в ~/.ssh/known_hosts не совпадает с полученным"
            info "если сервер переустанавливали, уберите старую запись:"
            info "  ssh-keygen -R $REMOTE_HOST"
            ;;
        *"Connection refused"*)
            warn "порт $SSH_PORT закрыт или sshd не запущен"
            ;;
        *"Connection timed out"*|*"Operation timed out"*|*"No route to host"*)
            warn "сервер недоступен на порту $SSH_PORT"
            info "если поднят полный туннель, проверьте, что маршрут до сервера идёт мимо него:"
            info "  ip route get $REMOTE_HOST"
            ;;
        *"Name or service not known"*|*"Could not resolve"*)
            warn "не разрешается имя $REMOTE_HOST"
            info "если поднят полный туннель, DNS мог уехать в него: resolvectl status tun0"
            ;;
        *)
            warn "разберитесь по выводу ssh выше"
            ;;
    esac

    printf '\n%sПроверьте вручную той же командой:%s\n' "$C_BOLD" "$C_RESET" >&2
    info "ssh -p $SSH_PORT $SSH_USER@$REMOTE_HOST true"
}

step "Проверка окружения"

[[ -f go.mod ]] || die "запускать нужно из корня репозитория (не найден go.mod)"
need go "установите Go 1.25 или новее"
need ssh
need scp
need sudo "нужен для установки клиента"

if (( USE_PASSWORD )); then
    need sshpass "установите: apt install sshpass"
    # Пароль читаем в переменную и передаём через окружение: в командной
    # строке он был бы виден любому процессу в системе через ps.
    read -rsp "    Пароль SSH для $SSH_USER@$REMOTE_HOST: " SSH_PASSWORD
    echo
    [[ -n "$SSH_PASSWORD" ]] || die "пустой пароль"
fi

ok "локальное окружение готово"

# ── Разведка на сервере ──────────────────────────────────────────────────

step "Подключение к $SSH_USER@$REMOTE_HOST"

# Причину отказа показываем целиком: без вывода ssh отладка превращается
# в гадание, а сообщений у него ровно столько, сколько нужно.
SSH_ERR="$WORKDIR/ssh.err"
if ! ssh_run true 2>"$SSH_ERR"; then
    printf '\n%sВывод ssh:%s\n' "$C_BOLD" "$C_RESET" >&2
    sed 's/^/    /' "$SSH_ERR" >&2
    ssh_failure_hint "$(cat "$SSH_ERR")"
    die "не удалось подключиться по SSH"
fi
ok "SSH работает"

REMOTE_INFO="$(ssh_run 'set -e
    echo "arch=$(uname -m)"
    echo "egress=$(ip route show default | awk "/default/ {for (i=1;i<=NF;i++) if (\$i==\"dev\") {print \$(i+1); exit}}")"
    echo "tun=$([ -e /dev/net/tun ] && echo yes || echo no)"
    echo "installed=$([ -f /etc/lvpn/server.json ] && echo yes || echo no)"
    echo "systemd=$(command -v systemctl >/dev/null && echo yes || echo no)"
    echo "routes<<END"
    ip route
    echo "END"
')" || die "не удалось собрать сведения о сервере"

remote_field() { sed -n "s/^$1=//p" <<<"$REMOTE_INFO" | head -1; }

REMOTE_ARCH="$(remote_field arch)"
EGRESS_IFACE="$(remote_field egress)"
HAS_TUN="$(remote_field tun)"
ALREADY_INSTALLED="$(remote_field installed)"
HAS_SYSTEMD="$(remote_field systemd)"

[[ "$HAS_TUN" == yes ]] || die "на сервере нет /dev/net/tun - загрузите модуль: modprobe tun"
[[ -n "$EGRESS_IFACE" ]] || die "не удалось определить внешний интерфейс сервера"

case "$REMOTE_ARCH" in
    x86_64|amd64)  REMOTE_GOARCH=amd64 ;;
    aarch64|arm64) REMOTE_GOARCH=arm64 ;;
    armv7l)        REMOTE_GOARCH=arm ;;
    *)             die "неизвестная архитектура сервера: $REMOTE_ARCH" ;;
esac

ok "архитектура $REMOTE_ARCH → GOARCH=$REMOTE_GOARCH"
ok "внешний интерфейс: $EGRESS_IFACE"
[[ "$HAS_SYSTEMD" == yes ]] || warn "systemd не найден, служба установлена не будет"

# Адрес сервера внутри туннеля - первый в подсети, как и выбирает сам сервер.
SUBNET_NETWORK="${SUBNET%%/*}"
SUBNET_PREFIX="${SUBNET_NETWORK%.*}"
SERVER_ADDR="${SERVER_ADDR:-$SUBNET_PREFIX.1}"

# Подсеть туннеля не должна пересекаться с уже существующими маршрутами -
# иначе часть локальной сети станет недоступной.
if sed -n '/^routes<<END/,/^END$/p' <<<"$REMOTE_INFO" | grep -qE "^${SUBNET_PREFIX//./\\.}\."; then
    warn "на сервере есть маршруты в $SUBNET_PREFIX.* - проверьте, что подсеть $SUBNET свободна"
fi
if ip route 2>/dev/null | grep -qE "^${SUBNET_PREFIX//./\\.}\."; then
    warn "локально есть маршруты в $SUBNET_PREFIX.* - возможен конфликт с $SUBNET"
fi

# ── Сборка ───────────────────────────────────────────────────────────────

step "Сборка бинарников"

mkdir -p "$WORKDIR/bin" "$WORKDIR/remote"

go build -o "$WORKDIR/bin/" ./cmd/... || die "сборка для локальной машины не удалась"
ok "клиент и утилиты собраны"

GOOS=linux GOARCH="$REMOTE_GOARCH" CGO_ENABLED=0 \
    go build -o "$WORKDIR/remote/" ./cmd/lvpn-server ./cmd/lvpn-ctl ./cmd/lvpn-keygen \
    || die "сборка для сервера не удалась"
ok "сервер собран под linux/$REMOTE_GOARCH"

KEYGEN="$WORKDIR/bin/lvpn-keygen"

# ── Ключи клиента ────────────────────────────────────────────────────────

step "Ключи клиента"

CLIENT_KEYS="$("$KEYGEN")"
CLIENT_PRIV="$(awk '/private_key/ {print $2}' <<<"$CLIENT_KEYS")"
CLIENT_PUB="$(awk '/public_key/ {print $2}' <<<"$CLIENT_KEYS")"
[[ -n "$CLIENT_PRIV" && -n "$CLIENT_PUB" ]] || die "не удалось сгенерировать ключи клиента"
ok "пара ключей клиента создана"

# ── Ветка: сервер уже установлен ─────────────────────────────────────────

if [[ "$ALREADY_INSTALLED" == yes ]] && (( ! REINSTALL )); then
    step "Сервер уже установлен - выписываем нового клиента"
    info "переустановка сменила бы ключ сервера и отключила всех существующих"
    info "клиентов; чтобы всё же переустановить, запустите с --reinstall"

    SERVER_PUB="$(ssh_run "$REMOTE_BIN_DIR/lvpn-server -config $REMOTE_CONF_DIR/server.json -show-key" 2>/dev/null)" \
        || die "не удалось получить публичный ключ работающего сервера"
    SERVER_PUB="$(tr -d '\r\n' <<<"$SERVER_PUB")"
    ok "публичный ключ сервера получен"

    # Обновляем утилиты на случай, если на сервере лежит версия постарше.
    scp_to "$WORKDIR/remote/lvpn-ctl" "$WORKDIR/remote/lvpn-keygen" /tmp/ >/dev/null
    ssh_run "install -m 0755 /tmp/lvpn-ctl /tmp/lvpn-keygen $REMOTE_BIN_DIR/ && rm -f /tmp/lvpn-ctl /tmp/lvpn-keygen"

    ssh_run "$REMOTE_BIN_DIR/lvpn-ctl peer add -name '$CLIENT_NAME' -key '$CLIENT_PUB'" \
        || die "не удалось добавить клиента (сервер запущен?)"
    ok "клиент $CLIENT_NAME добавлен без перезапуска сервера"

    # Параметры подключения берём из конфигурации сервера, а не из флагов:
    # работающий сервер слушает то, что у него прописано, а не то, что
    # передали этому запуску скрипта.
    json_string_field() {
        local field="$1" raw
        raw="$(ssh_run "grep -o '\"$field\"[[:space:]]*:[[:space:]]*\"[^\"]*\"' $REMOTE_CONF_DIR/server.json | head -1" 2>/dev/null)" || return 0
        sed -n 's/.*:[[:space:]]*"\(.*\)"[[:space:]]*$/\1/p' <<<"$(tr -d '\r' <<<"$raw")"
    }

    REMOTE_LISTEN="$(json_string_field listen)"
    [[ -n "$REMOTE_LISTEN" ]] && VPN_PORT="${REMOTE_LISTEN##*:}"
    VPN_PORT="${VPN_PORT:-443}"

    REMOTE_SNI="$(json_string_field tls_server_name)"
    SNI="${SNI:-$REMOTE_SNI}"

    REMOTE_SUBNET="$(json_string_field subnet)"
    if [[ -n "$REMOTE_SUBNET" ]]; then
        SUBNET="$REMOTE_SUBNET"
        SUBNET_NETWORK="${SUBNET%%/*}"
        SERVER_ADDR="${SUBNET_NETWORK%.*}.1"
    fi

    ok "порт $VPN_PORT, подсеть $SUBNET"
    SERVER_INSTALLED=0
else
    SERVER_INSTALLED=1
fi

# ── Установка сервера ────────────────────────────────────────────────────

if (( SERVER_INSTALLED )); then
    if [[ "$ALREADY_INSTALLED" == yes ]]; then
        step "Переустановка сервера"
        warn "ключ сервера будет заменён: все существующие клиенты отключатся"
        read -rp "    Продолжить? [y/N] " answer
        [[ "$answer" =~ ^[YyДд]$ ]] || die "отменено"
    else
        step "Установка сервера"
    fi

    SERVER_KEYS="$("$KEYGEN")"
    SERVER_PRIV="$(awk '/private_key/ {print $2}' <<<"$SERVER_KEYS")"
    SERVER_PUB="$(awk '/public_key/ {print $2}' <<<"$SERVER_KEYS")"
    [[ -n "$SERVER_PRIV" && -n "$SERVER_PUB" ]] || die "не удалось сгенерировать ключи сервера"

    resolve_sni

    # Клиент попадает в конфигурацию, а значит становится администратором:
    # с этой машины разворачивали сервер, и управлять доступом логично отсюда.
    cat >"$WORKDIR/server.json" <<EOF
{
  "listen": ":$VPN_PORT",
  "private_key": "$SERVER_PRIV",
  "tls_server_name": "$TLS_NAME",

  "subnet": "$SUBNET",
  "address": "$SERVER_ADDR",
  "mtu": $MTU,
  "tun_name": "",

  "setup_nat": true,
  "egress_interface": "$EGRESS_IFACE",
  "allow_peer_to_peer": true,

  "dns": [$DNS],
  "routes": [],

  "peer_store": "/var/lib/lvpn/peers.json",
  "admin_socket": "/run/lvpn/admin.sock",

  "peers": [
    { "name": "$CLIENT_NAME", "public_key": "$CLIENT_PUB", "role": "admin" }
  ]
}
EOF

    info "загрузка файлов"
    scp_to "$WORKDIR/remote/lvpn-server" "$WORKDIR/remote/lvpn-ctl" \
           "$WORKDIR/remote/lvpn-keygen" /tmp/ >/dev/null
    scp_to "$WORKDIR/server.json" /tmp/lvpn-server.json >/dev/null

    ssh_run "set -e
        install -d -m 0755 $REMOTE_BIN_DIR
        install -m 0755 /tmp/lvpn-server /tmp/lvpn-ctl /tmp/lvpn-keygen $REMOTE_BIN_DIR/
        install -d -m 0700 $REMOTE_CONF_DIR
        install -m 0600 /tmp/lvpn-server.json $REMOTE_CONF_DIR/server.json
        rm -f /tmp/lvpn-server /tmp/lvpn-ctl /tmp/lvpn-keygen /tmp/lvpn-server.json
    " || die "не удалось разложить файлы на сервере"
    ok "бинарники и конфигурация установлены"

    if [[ "$HAS_SYSTEMD" == yes ]]; then
        ssh_run "cat >/etc/systemd/system/lvpn.service <<'UNIT'
[Unit]
Description=lvpn server
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$REMOTE_BIN_DIR/lvpn-server -config $REMOTE_CONF_DIR/server.json
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=5
StateDirectory=lvpn
RuntimeDirectory=lvpn

[Install]
WantedBy=multi-user.target
UNIT
        systemctl daemon-reload
        systemctl enable lvpn >/dev/null 2>&1
        systemctl restart lvpn
        " || die "не удалось запустить службу"

        sleep 2
        if ! ssh_run "systemctl is-active --quiet lvpn"; then
            ssh_run "journalctl -u lvpn -n 30 --no-pager" >&2 || true
            die "служба не поднялась, журнал выше"
        fi
        ok "служба lvpn запущена и добавлена в автозапуск"
    else
        warn "systemd нет - запустите вручную: $REMOTE_BIN_DIR/lvpn-server -config $REMOTE_CONF_DIR/server.json"
    fi

    # Локальный файрвол открываем, если он вообще включён; за провайдерский
    # ответить может только человек.
    ssh_run "command -v ufw >/dev/null && ufw status | grep -q 'Status: active' && ufw allow $VPN_PORT/udp >/dev/null 2>&1" \
        && ok "порт $VPN_PORT/udp открыт в ufw" || true
fi

# ── Клиент ───────────────────────────────────────────────────────────────

step "Установка клиента"

resolve_sni
FULL_TUNNEL_JSON=false
(( FULL_TUNNEL )) && FULL_TUNNEL_JSON=true

cat >"$WORKDIR/client.json" <<EOF
{
  "server": "$REMOTE_HOST:$VPN_PORT",
  "server_key": "$SERVER_PUB",
  "private_key": "$CLIENT_PRIV",

  "name": "$CLIENT_NAME",
  "sni": "$CLIENT_SNI",
  "tun_name": "",

  "full_tunnel": $FULL_TUNNEL_JSON,
  "routes": [],

  "dns": [],
  "keep_system_dns": false
}
EOF

sudo install -d -m 0700 "$LOCAL_CONF_DIR"
if sudo test -f "$LOCAL_CONF_DIR/client.json"; then
    BACKUP="$LOCAL_CONF_DIR/client.json.$(date +%Y%m%d-%H%M%S).bak"
    sudo cp "$LOCAL_CONF_DIR/client.json" "$BACKUP"
    warn "прежний конфиг сохранён: $BACKUP"
fi
sudo install -m 0600 "$WORKDIR/client.json" "$LOCAL_CONF_DIR/client.json"
sudo install -m 0755 \
    "$WORKDIR/bin/lvpn-client" \
    "$WORKDIR/bin/lvpn-ctl" \
    "$WORKDIR/bin/lvpn-keygen" \
    /usr/local/bin/
ok "клиент установлен, конфигурация в $LOCAL_CONF_DIR/client.json"
ok "lvpn-ctl и lvpn-keygen поставлены - этой машиной можно управлять доступом"

if (( CLIENT_SERVICE )); then
    sudo tee /etc/systemd/system/lvpn-client.service >/dev/null <<UNIT
[Unit]
Description=lvpn client
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/lvpn-client -config $LOCAL_CONF_DIR/client.json
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
    sudo systemctl daemon-reload
    sudo systemctl enable --now lvpn-client
    sleep 2
    if sudo systemctl is-active --quiet lvpn-client; then
        ok "служба lvpn-client запущена"
    else
        sudo journalctl -u lvpn-client -n 20 --no-pager >&2 || true
        warn "служба клиента не поднялась, журнал выше"
    fi
fi

# ── Итог ─────────────────────────────────────────────────────────────────

step "Готово"

cat <<EOF
    Сервер:          $REMOTE_HOST:$VPN_PORT (UDP)
    Ключ сервера:    $SERVER_PUB
    Подсеть:         $SUBNET
    Имя клиента:     $CLIENT_NAME
    Полный туннель:  $( ((FULL_TUNNEL)) && echo да || echo нет )

$( ((CLIENT_SERVICE)) || cat <<'HINT'
    Запустить клиент:
      sudo lvpn-client -config /etc/lvpn/client.json

HINT
)    Управление доступом отсюда, не заходя на сервер
    (ключ этой машины прописан администратором, VPN-клиент запускать не нужно):
      lvpn-ctl -remote $LOCAL_CONF_DIR/client.json status
      lvpn-ctl -remote $LOCAL_CONF_DIR/client.json peer list

    Выдать готовый конфиг новому устройству:
      lvpn-ctl -remote $LOCAL_CONF_DIR/client.json \
        peer new -name телефон -endpoint $REMOTE_HOST:$VPN_PORT -o телефон.json

    То же самое с самого сервера - через локальный сокет, без -remote:
      lvpn-ctl status

    Добавить ещё одну клиентскую машину - запустите этот же скрипт на ней:
      ./deploy.sh -H $REMOTE_HOST${USE_PASSWORD:+ -p}

EOF

if (( SERVER_INSTALLED )); then
    warn "откройте UDP/$VPN_PORT в панели провайдера - локальный файрвол этого не покрывает"
fi

if (( CLIENT_SERVICE )); then
    info "проверка связи: ping -c3 $SERVER_ADDR"
else
    info "после запуска клиента проверьте связь: ping -c3 $SERVER_ADDR"
fi
