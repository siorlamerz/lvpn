#!/usr/bin/env bash
#
# Собирает архивы релиза для Linux и считает контрольные суммы.
#
# Мобильные библиотеки сюда не входят: gomobile требует Android SDK и Xcode,
# которых на машине сборки может не быть. Их собирают отдельно, см. MOBILE.md.
#
# Запускать из корня репозитория.

set -euo pipefail

DIST=dist
PLATFORMS=(linux/amd64 linux/arm64 linux/arm)
BINARIES=(lvpn-server lvpn-client lvpn-ctl lvpn-keygen)

[[ -f go.mod ]] || { echo "запускать из корня репозитория" >&2; exit 1; }

# Версию берём из тега: она попадает в бинарники сама, через данные сборки,
# но в имени архива её тоже надо видеть.
VERSION="$(git describe --tags --exact-match 2>/dev/null || git describe --tags 2>/dev/null || echo dev)"

if [[ -n "$(git status --porcelain)" ]]; then
    echo "внимание: в рабочем каталоге есть несохранённые правки," >&2
    echo "они попадут в сборку и будут помечены как dirty" >&2
fi

rm -rf "$DIST"
mkdir -p "$DIST"

echo "версия: $VERSION"

for platform in "${PLATFORMS[@]}"; do
    os="${platform%/*}"
    arch="${platform#*/}"
    name="lvpn-${VERSION}-${os}-${arch}"
    stage="$DIST/$name"

    mkdir -p "$stage"

    for binary in "${BINARIES[@]}"; do
        # CGO_ENABLED=0 даёт статический бинарник: он запустится на любом
        # дистрибутиве независимо от версии libc.
        CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
            go build -trimpath -ldflags="-s -w" \
            -o "$stage/$binary" "./cmd/$binary"
    done

    # Кладём рядом то, без чего бинарники бесполезны.
    cp README.md DEPLOY.md MOBILE.md LICENSE "$stage/"
    cp -r examples "$stage/"

    tar -czf "$DIST/$name.tar.gz" -C "$DIST" "$name"
    rm -rf "$stage"

    printf '  %-32s %s\n' "$name.tar.gz" "$(du -h "$DIST/$name.tar.gz" | cut -f1)"
done

# Контрольные суммы одним файлом: так их проще проверить одной командой.
( cd "$DIST" && sha256sum ./*.tar.gz > SHA256SUMS )

echo
echo "готово, файлы в $DIST/"
echo "проверить: cd $DIST && sha256sum -c SHA256SUMS"
