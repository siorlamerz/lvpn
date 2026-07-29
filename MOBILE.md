# Встраивание в мобильное приложение

Ядро собирается в библиотеку для Android и iOS через gomobile. Приложение
создаёт туннель средствами системы, отдаёт ядру файловый дескриптор, а всё
остальное - рукопожатие, шифрование, ротация ключей, переподключение -
происходит внутри.

Общая часть встраивания описана в [README](README.md#встраивание-ядра),
здесь только мобильные платформы.

---

## Содержание

- [Что понадобится](#что-понадобится)
- [Сборка библиотеки](#сборка-библиотеки)
- [Android](#android)
- [iOS](#ios)
- [Справочник API](#справочник-api)
- [Выдача конфигураций пользователям](#выдача-конфигураций-пользователям)
- [Подводные камни](#подводные-камни)

---

## Что понадобится

**Android:** JDK 17+, Android SDK, NDK. Минимальная версия API 21.

**iOS:** macOS с Xcode, аккаунт разработчика с правом на
`Network Extensions` - без него `NEPacketTunnelProvider` не запустится
даже на своём устройстве.

**Оба:** Go 1.25+ и gomobile.

```sh
go install golang.org/x/mobile/cmd/gomobile@latest
gomobile init
```

Зависимость `golang.org/x/mobile` уже записана в `go.mod` директивой `tool`:
без неё `gomobile bind` отказывается работать с сообщением
«requires golang.org/x/mobile in the current module».

---

## Сборка библиотеки

```sh
export ANDROID_HOME="$HOME/Android/Sdk"
export ANDROID_NDK_HOME="$HOME/Android/Sdk/ndk/26.1.10909125"

gomobile bind -target=android -androidapi 21 -o lvpn.aar \
    github.com/siorlamerz/lvpn/mobile

gomobile bind -target=ios -o Lvpn.xcframework \
    github.com/siorlamerz/lvpn/mobile
```

**Флаг `-androidapi 21` обязателен.** По умолчанию gomobile целится в API 16,
а NDK начиная с 23-й версии поддерживает только 21 и выше. Без флага сборка
падает с сообщением вида `unsupported API version 16 (not in 21..34)`,
причём вторая строка про `ndk-bundle/meta/platforms.json` сбивает с толку:
это запасная попытка найти NDK в устаревшей раскладке, а не причина отказа.

Полученный `.aar` кладётся в `app/libs` и подключается в Gradle,
`.xcframework` добавляется в проект Xcode.

Собирать можно и под конкретные архитектуры, если размер приложения важен:

```sh
gomobile bind -target=android/arm64 -androidapi 21 -o lvpn.aar \
    github.com/siorlamerz/lvpn/mobile
```

Рантайм Go добавляет 5-10 МБ на архитектуру. Для VPN-приложения это
приемлемо, но не бесплатно.

### Почему нужен фасад

Напрямую пакет `client` через gomobile не отдаётся: через границу проходят
только числа, строки, `bool`, `[]byte`, `error` и интерфейсы с такими же
сигнатурами. Ни мапы, ни срезы, ни произвольные структуры туда не пролезают,
поэтому `client.Options` наружу отдать нельзя.

Пакет `mobile` сводит всё к строкам и числам. Конфигурация передаётся как
JSON, состояние возвращается как JSON, обратные вызовы оформлены
интерфейсами с одним методом.

---

## Android

### Служба

```kotlin
import lvpn.Lvpn          // пакет из lvpn.aar
import lvpn.Tunnel

class LvpnService : VpnService() {
    private val tunnel: Tunnel = Lvpn.newTunnel()

    fun connect(configJson: String, address: String, mtu: Int) {
        val pfd = Builder()
            .addAddress(address, 24)      // адрес из выданной конфигурации
            .addRoute("0.0.0.0", 0)       // весь трафик в туннель
            .addDnsServer("1.1.1.1")
            .setMtu(mtu)
            .setSession("lvpn")
            .establish() ?: throw IllegalStateException("не удалось создать туннель")

        // Обязательно: см. раздел про подводные камни.
        tunnel.setSocketProtector { fd -> protect(fd) }

        tunnel.setStateListener { json -> onState(json) }
        tunnel.setLogger { level, message -> Log.d("lvpn", "$level: $message") }

        tunnel.start(configJson, pfd.fd.toLong(), mtu.toLong())
    }

    fun disconnect() {
        tunnel.stop()
    }
}
```

### Настройка туннеля

Адрес, маршруты и DNS задаёт `VpnService.Builder`, а не ядро: система
настраивает их при создании туннеля, поэтому ядру остаётся только возить
пакеты. Значения берутся из конфигурации, выданной сервером.

Раздельный туннель делается через `addRoute` для нужных подсетей вместо
`0.0.0.0/0`. Отдельные приложения выводятся из туннеля через
`addDisallowedApplication`.

### Разрешения

```xml
<uses-permission android:name="android.permission.INTERNET" />
<uses-permission android:name="android.permission.FOREGROUND_SERVICE" />

<service
    android:name=".LvpnService"
    android:permission="android.permission.BIND_VPN_SERVICE"
    android:exported="false">
    <intent-filter>
        <action android:name="android.net.VpnService" />
    </intent-filter>
</service>
```

Перед первым запуском нужно спросить у пользователя согласие через
`VpnService.prepare(context)`.

Служба должна работать как foreground service с постоянным уведомлением,
иначе система остановит её при переходе приложения в фон.

---

## iOS

### Расширение

Туннель на iOS живёт в отдельном расширении типа `Packet Tunnel Provider`,
а не в самом приложении.

```swift
import NetworkExtension
import Lvpn

class PacketTunnelProvider: NEPacketTunnelProvider {
    private let tunnel = LvpnNewTunnel()

    override func startTunnel(options: [String: NSObject]?) async throws {
        guard let configJson = protocolConfiguration.providerConfiguration?["config"] as? String else {
            throw NSError(domain: "lvpn", code: 1)
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "203.0.113.10")

        let ipv4 = NEIPv4Settings(addresses: ["10.9.0.10"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        settings.dnsSettings = NEDNSSettings(servers: ["1.1.1.1"])
        settings.mtu = 1200

        try await setTunnelNetworkSettings(settings)

        tunnel.setStateListener(StateHandler())
        tunnel.setLogger(LogHandler())
        try tunnel.start(configJson, fd: tunnelFileDescriptor, mtu: 1200)
    }

    override func stopTunnel(with reason: NEProviderStopReason) async {
        tunnel.stop()
    }
}
```

Защита сокета на iOS не нужна: расширение свой трафик в туннель не
заворачивает.

### Получение дескриптора

Официального способа получить файловый дескриптор туннеля в
`NEPacketTunnelProvider` нет. Все реализации, включая WireGuard, достают его
перебором дескрипторов процесса и поиском сокета с протоколом `utun`.
Подход держится на недокументированном поведении и может сломаться в новой
версии системы - учитывайте это.

Альтернатива - работать через `packetFlow.readPackets` и
`packetFlow.writePackets` вместо дескриптора. Тогда вместо `device.FromFD`
нужна своя реализация `device.Device` поверх этих вызовов, и подключать её
придётся не через `mobile`, а напрямую через `client.Options`.

### Права

В `entitlements` нужны `com.apple.developer.networking.networkextension`
с типом `packet-tunnel-provider`. Аккаунт разработчика должен иметь право
на Network Extensions.

---

## Справочник API

| Метод | Что делает |
|---|---|
| `newTunnel()` | создаёт неподключённый туннель |
| `start(configJson, fd, mtu)` | поднимает туннель, **не блокирует** |
| `stop()` | останавливает и ждёт освобождения ресурсов, максимум 5 секунд |
| `isRunning()` | запущен ли; это **не** значит «подключён» |
| `status()` | снимок состояния в виде JSON |
| `setStateListener(l)` | те же данные, но по событию |
| `setLogger(l)` | журнал ядра с уровнем отдельно от текста |
| `setSocketProtector(p)` | вывод сокета из-под туннеля, только Android |
| `generateKeyPair()` | пара ключей в виде JSON |

`start` возвращается сразу, не дожидаясь подключения: приложение вызывает
его из потока интерфейса, и блокировать этот поток нельзя. За ходом дела
следят через `setStateListener` или опросом `status`.

### Состояние

```json
{
  "state": 2,
  "state_text": "подключено",
  "connected": true,
  "address": "10.9.0.10/24",
  "server": "203.0.113.10:443",
  "interface": "tun0",
  "mtu": 1200,
  "rx_bytes": 1048576,
  "tx_bytes": 524288,
  "since": "2026-07-29T12:00:00Z",
  "last_error": ""
}
```

| `state` | `state_text` | Значение |
|---|---|---|
| 0 | остановлено | не запущен или остановлен |
| 1 | подключение | идёт подключение или рукопожатие |
| 2 | подключено | туннель поднят, трафик идёт |
| 3 | переподключение | связь оборвалась, ждём следующей попытки |

Имена полей - часть внешнего договора и закреплены тестами: их переименование
сломало бы разбор в приложении молча.

Переподключение при обрывах ядро делает само, с паузой от 1 до 30 секунд.
Приложению вмешиваться не нужно: состояние `переподключение` носит
информационный характер.

---

## Выдача конфигураций пользователям

Ядру нужна строка с содержимым `client.json`. Откуда она возьмётся -
дело приложения.

**Самый простой путь.** Администратор выписывает конфигурацию на сервере
и передаёт её пользователю:

```sh
lvpn-ctl peer new -name phone -endpoint vpn.example.net:443 -o phone.json
```

Файл содержит приватный ключ, поэтому передавать его нужно защищённым
каналом. В приложении это обычно QR-код или ссылка.

**Путь надёжнее.** Приватный ключ создаётся на устройстве и никуда не едет:

```kotlin
val keys = JSONObject(Lvpn.generateKeyPair())
val publicKey = keys.getString("public_key")   // отправить на сервер
val privateKey = keys.getString("private_key") // оставить на устройстве
```

Публичный ключ уходит на сервер, там выполняется `lvpn-ctl peer add`,
в ответ приложение получает адрес сервера и его публичный ключ и собирает
конфигурацию само.

**Через биллинг.** Сервис подписок держит у себя конфигурацию клиента с
ключом администратора и выписывает пользователей удалённо, не заходя на
сервер. Подробности в [README](README.md#управление-с-машины-администратора).

---

## Подводные камни

### Защита сокета на Android

`VpnService` заворачивает в туннель **весь** трафик приложения, включая его
собственный. Без защиты сокет QUIC попадёт в туннель, который сам же и
обслуживает, и подключение не состоится никогда.

```kotlin
tunnel.setSocketProtector { fd -> protect(fd) }
```

Вызывать до `start`. Если защита не сработает, ядро прервёт подключение и
сообщит об этом в состоянии - молчаливого зацикливания не будет.

### Память расширения на iOS

У сетевого расширения жёсткий лимит памяти: исторически 15 МБ, в новых
версиях около 50. Сборщик мусора Go в него может не влезть, и система убьёт
расширение без объяснений.

Что помогает:

- `debug.SetGCPercent(10)` - чаще собирать мусор ценой процессорного времени;
- `debug.FreeOSMemory()` после установки соединения;
- меньший MTU: буферы выделяются под него.

Смотрите, как это решено в wireguard-apple - там та же задача решена в бою.

### MTU

Значение в `setMtu` и в `start` должно совпадать. Ядро само измеряет
фактический предел при подключении и понижает MTU, если путь не держит,
но интерфейс системы оно поменять не может: его создало приложение.

Если в состоянии видно, что применённый `mtu` меньше заданного, стоит
пересоздать туннель с новым значением.

### Сборка не находит NDK

| Сообщение | Причина |
|---|---|
| `requires golang.org/x/mobile in the current module` | собираете из чужого модуля; в этом репозитории зависимость уже записана |
| `unsupported API version 16 (not in 21..34)` | не задан `-androidapi 21` |
| `no usable NDK` вместе с упоминанием `ndk-bundle` | обычно следствие предыдущей строки, а не отдельная проблема |
| `toolchain not installed` | не выполнен `gomobile init` |

Проверить, что NDK на месте:

```sh
ls ~/Android/Sdk/ndk/*/meta/platforms.json
```

Файл `meta/platforms.json` есть у NDK начиная с 19-й версии. Если его нет,
NDK устаревший, и его нужно переустановить через `sdkmanager`.

### Один экземпляр

`Tunnel` рассчитан на один экземпляр в приложении. Повторный `start` на
работающем туннеле отвергается: иначе первый остался бы висеть вместе со
своими горутинами.

### Фоновый режим

На Android служба должна быть foreground service с постоянным уведомлением,
иначе система остановит её при переходе в фон. На iOS расширение живёт по
своим правилам и может быть выгружено системой - обрабатывайте
`stopTunnel`.
