# ESP32 Gate Opener

Opens an old driveway gate from a phone, for about $10 in parts. The gate had no app and no network connection, only a remote that kept getting lost. An ESP32 now presses the remote's button through a relay.

![Wiring: ESP32 to relay to remote](docs/wiring_esp_relay_remote.svg)

## How it works
- **Over the internet:** the app and the ESP32 talk through an MQTT broker.
- **No internet:** the app falls back to Bluetooth Classic (SPP).
- **Isolation:** the relay contacts sit across the remote's button. The 3.3 V ESP32 never touches the remote's 12 V battery circuit.

### Opening over the internet
```mermaid
sequenceDiagram
    participant App
    participant Broker as MQTT broker
    participant ESP32
    App->>Broker: open request
    Broker->>ESP32: open request
    ESP32->>Broker: one-time challenge (valid 30 s)
    Broker->>App: challenge
    App->>Broker: HMAC-SHA256(challenge, key)
    Broker->>ESP32: response
    ESP32->>ESP32: verify, then pulse the relay
    ESP32->>Broker: acknowledgement
    Broker->>App: acknowledgement
```
Each challenge works once, so recording a message and replaying it does not open the gate. The key itself is never sent over the internet.

## Problems solved
- **The remote ignored short presses.** A short pulse was not enough; the firmware now holds the output for 5 seconds.
- **The remote runs on a 12 V A23 battery,** while the ESP32 is a 3.3 V device. A relay solved it without touching the remote's supply.
- **Bluetooth, Wi-Fi and MQTT do not fit** in the default ESP32 flash layout, so the build uses the "Huge APP" partition scheme.

## Security limits
- All phones share one key, stored inside the app. Anyone who has the APK can open the gate, and revoking access means changing the key everywhere. Per-phone keys would be the next step.
- The public MQTT broker is unencrypted. Messages can be seen or blocked, but not forged without the key.
- The real key, device address and APK are deliberately not in this repository.

## Build
**Firmware:** copy `firmware/esp32_bt_opener/secrets.example.h` to `secrets.h` and fill it in. In the Arduino IDE choose *ESP32 Dev Module* and *Partition Scheme: Huge APP*.

**Android app:** plain Java, no Gradle. Copy `android/Secrets.java.example` to `android/src/com/example/esp32opener/Secrets.java`, use the same values, then build with the Android SDK command-line tools (`javac`, `d8`, `aapt`, `zipalign`, `apksigner`).

`android/tools/TestRemoteOpener.java` runs the app's protocol code on a PC against a simulated gate, including wrong-key and replay attempts.

Code comments are partly in Hebrew. *I used Claude (AI) as an assistant for the code.*
