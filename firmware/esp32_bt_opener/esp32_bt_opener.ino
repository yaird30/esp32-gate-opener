/*
 * ESP32 (GOOUUU) - GATE OPENER  (Bluetooth Classic SPP + WiFi)
 * -------------------------------------------------------------
 * מתחבר מהאפליקציה לפי כתובת MAC של הבלוטוס.
 *
 * פקודות שמגיעות מהאפליקציה (כל פקודה בשורה משלה):
 *   OPEN              -> P4 + P12 מוציאים 3.3V למשך 5 שניות.
 *   WIFI_SSID=<שם>    -> שם רשת ה-WiFi לחיבור.
 *   WIFI_PASS=<סיסמה> -> סיסמת הרשת. אחרי השורה הזאת ה-ESP מנסה להתחבר.
 *                        אם הצליח - הרשת נשמרת כרשת ברירת המחדל,
 *                        וה-ESP יתחבר אליה לבד בכל הדלקה.
 *   WIFI_STATUS       -> ה-ESP מחזיר את מצב ה-WiFi ואת מצב האינטרנט:
 *                        WIFI_STATE UP <ip> <ssid> / DOWN <ssid> / NONE
 *                        ואחריו NET_STATE UP / DOWN / NOKEY
 *   NET_KEY=<id>:<key> -> בדיקת המפתח לפתיחה דרך האינטרנט (id = 16 hex, key = 64 hex).
 *                        המפתח קבוע ומשותף (NET_ID_FIXED / NET_KEY_FIXED), צרוב גם ב-APK.
 *                        שום דבר לא נשמר. תשובה: KEY_OK (אותו מפתח) /
 *                        KEY_LOCKED (מפתח אחר) / KEY_BAD (פורמט שגוי).
 *                        המפתח אף פעם לא נשלח חזרה ולא מודפס.
 *
 * פתיחה דרך האינטרנט (MQTT, broker.hivemq.com:1883):
 *   האפליקציה שולחת בקשה -> ה-ESP מחזיר אתגר חד-פעמי (30 שניות) ->
 *   האפליקציה מחזירה HMAC-SHA256 של האתגר עם המפתח -> ה-ESP בודק ופותח.
 *   טופיקים: gateopener/<id>/req, /chal, /open, /ack
 *
 * כל טלפון שמותקן בו ה-APK יכול לפתוח (גם דרך האינטרנט) - אין שלב צימוד.
 *
 * העלאה:
 *   1. Arduino IDE -> Tools -> Board -> "ESP32 Dev Module"
 *   2. Tools -> Partition Scheme -> "Huge APP (3MB No OTA/1MB SPIFFS)"
 *      (חובה! בלוטוס + WiFi + MQTT ביחד לא נכנסים בחלוקה הרגילה)
 *   3. בחר את ה-COM הנכון, לחץ Upload.
 *   4. Serial Monitor במהירות 115200 -> מופיעה כתובת ה-MAC של הבלוטוס.
 *
 * שים לב: זה Bluetooth Classic (SPP), לא BLE. ה-WiFi של ה-ESP32 הוא 2.4GHz בלבד.
 */

#include "BluetoothSerial.h"
#include "esp_bt_device.h"
#include <WiFi.h>
#include <Preferences.h>
#include "mqtt_client.h"            // esp-mqtt (מובנה בליבת ה-ESP32)
#include "mbedtls/md.h"             // HMAC-SHA256
#include "esp_random.h"             // esp_fill_random
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"

// ---- הגדרות שאפשר לשנות ----
#define OUTPUT_PIN       4          // יציאת ה-3.3V הלוגית (GPIO4 / P4) - לממסר
#define LED_PIN          12         // יציאת ה-LED לחיווי (GPIO12 / P12)
#define PULSE_MS         5000       // משך המתח במילישניות (5 שניות)
#define BT_DEVICE_NAME   "ESP32-Opener"   // השם שיופיע בסריקת בלוטוס
#define WIFI_TEST_MS     20000      // כמה זמן מנסים להתחבר לרשת חדשה (20 שניות)
#define WIFI_RETRY_MS    30000      // כל כמה זמן מנסים שוב להתחבר לרשת השמורה
#define MQTT_URI         "mqtt://broker.hivemq.com:1883"   // שרת ה-MQTT (אותו שרת באפליקציה)
#define NONCE_MS         30000      // כמה זמן אתגר חד-פעמי בתוקף (30 שניות)
// מפתח קבוע לפתיחה דרך האינטרנט - אותם ערכים בדיוק כמו ב-APK.
// מי שיש לו את ה-APK יכול לפתוח את השער. לביטול: משנים את שניהם כאן ובאפליקציה ובונים מחדש.
#include "secrets.h"              // NET_ID_FIXED, NET_KEY_FIXED (copy secrets.example.h)
// -----------------------------

BluetoothSerial SerialBT;
Preferences prefs;                  // זיכרון קבוע (נשמר גם בלי מתח)

// --- פולס פתיחה ---
unsigned long pulseEndMs = 0;       // מתי לכבות את הפין
bool pulseActive = false;

// --- קליטת שורות מהבלוטוס ---
String lineBuf = "";
bool lineOverflow = false;
#define BT_LINE_MAX 120              // WIFI_PASS= (10) + סיסמה עד 63 תווים; NET_KEY= שורה של 89 תווים

// --- WiFi ---
String savedSsid = "";              // רשת ברירת המחדל (שמורה בזיכרון הקבוע)
String savedPass = "";
String pendingSsid = "";            // רשת חדשה שנמצאת כרגע בבדיקה
String pendingPass = "";
bool wifiTesting = false;           // true בזמן ניסיון חיבור לרשת חדשה
unsigned long wifiTestEndMs = 0;
unsigned long lastRetryMs = 0;
volatile bool gotIpEvent = false;   // נדלק כשה-ESP קיבל כתובת IP מהראוטר

volatile bool wifiEverGotIp = false; // קיבלנו IP לפחות פעם אחת (רק אז מפעילים MQTT)

void onWifiGotIp(arduino_event_id_t event) {
  gotIpEvent = true;
  wifiEverGotIp = true;
}

// --- פתיחה דרך האינטרנט (MQTT) ---
#define NET_ID_LEN   16             // id = 16 תווי hex
#define NET_KEY_LEN  32             // key = 32 בייט (64 תווי hex)
#define MQTT_PAYLOAD_MAX 100        // ההודעה הכי ארוכה: 32 + 1 + 64 = 97 תווים

char netId[NET_ID_LEN + 1] = "";    // ריק = אין מפתח
uint8_t netKey[NET_KEY_LEN];
bool hasNetKey = false;
esp_mqtt_client_handle_t mqttClient = nullptr;
volatile bool mqttConnected = false;
int lastNetReported = -1;           // מצב האינטרנט האחרון שדווח לאפליקציה
char mqttClientId[8 + NET_ID_LEN];  // gate-<id>
char topicReq[48], topicChal[48], topicOpen[48], topicAck[48];

// הודעה שמגיעה מה-MQTT (ממשימה אחרת) ועוברת ל-loop דרך תור
#define MSG_REQ  1
#define MSG_OPEN 2
struct MqttMsg {
  uint8_t kind;
  char payload[MQTT_PAYLOAD_MAX];   // תמיד מסתיים ב-NUL
};
QueueHandle_t mqttQueue = nullptr;

// אתגר חד-פעמי פעיל (רק אחד בכל רגע)
char activeNonce[33] = "";
bool nonceValid = false;
unsigned long nonceExpiryMs = 0;

// ---- עזרי hex ----
int hexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;                        // רק אותיות קטנות
}
bool isLowerHex(const char* s, int n) {
  for (int i = 0; i < n; i++) if (hexVal(s[i]) < 0) return false;
  return true;
}
bool hexToBytes(const char* s, uint8_t* out, int nBytes) {
  for (int i = 0; i < nBytes; i++) {
    int h = hexVal(s[2 * i]), l = hexVal(s[2 * i + 1]);
    if (h < 0 || l < 0) return false;
    out[i] = (uint8_t)((h << 4) | l);
  }
  return true;
}
void bytesToHex(const uint8_t* in, int nBytes, char* out) {
  static const char* digits = "0123456789abcdef";
  for (int i = 0; i < nBytes; i++) {
    out[2 * i] = digits[in[i] >> 4];
    out[2 * i + 1] = digits[in[i] & 0x0F];
  }
  out[2 * nBytes] = 0;
}
// השוואה בזמן קבוע (לא נעצרים בהבדל הראשון)
bool constTimeEq(const uint8_t* a, const uint8_t* b, int n) {
  uint8_t diff = 0;
  for (int i = 0; i < n; i++) diff |= a[i] ^ b[i];
  return diff == 0;
}

// ה-handler של ה-MQTT רץ במשימה אחרת: רק מעתיקים לתור, בלי עבודה אמיתית
bool topicIs(esp_mqtt_event_handle_t e, const char* t) {
  int n = strlen(t);
  return e->topic_len == n && memcmp(e->topic, t, n) == 0;
}
void onMqttEvent(void* arg, esp_event_base_t base, int32_t eventId, void* eventData) {
  esp_mqtt_event_handle_t e = (esp_mqtt_event_handle_t)eventData;
  switch ((esp_mqtt_event_id_t)eventId) {
    case MQTT_EVENT_CONNECTED:
      esp_mqtt_client_subscribe_single(e->client, topicReq, 0);
      esp_mqtt_client_subscribe_single(e->client, topicOpen, 0);
      mqttConnected = true;
      break;
    case MQTT_EVENT_DISCONNECTED:
      mqttConnected = false;
      break;
    case MQTT_EVENT_DATA: {
      // הודעה בכמה חלקים / ארוכה מדי -> מתעלמים
      if (e->current_data_offset != 0) break;
      if (e->total_data_len != e->data_len) break;
      if (e->data_len < 0 || e->data_len >= MQTT_PAYLOAD_MAX) break;
      MqttMsg m;
      if (topicIs(e, topicReq)) m.kind = MSG_REQ;
      else if (topicIs(e, topicOpen)) m.kind = MSG_OPEN;
      else break;
      memcpy(m.payload, e->data, e->data_len);
      m.payload[e->data_len] = 0;
      if (mqttQueue) xQueueSend(mqttQueue, &m, 0);   // בלי לחכות
      break;
    }
    default:
      break;
  }
}

// יוצר ומפעיל לקוח MQTT לפי ה-id השמור (רק מ-loop)
void mqttStartClient() {
  snprintf(mqttClientId, sizeof(mqttClientId), "gate-%s", netId);
  snprintf(topicReq,  sizeof(topicReq),  "gateopener/%s/req",  netId);
  snprintf(topicChal, sizeof(topicChal), "gateopener/%s/chal", netId);
  snprintf(topicOpen, sizeof(topicOpen), "gateopener/%s/open", netId);
  snprintf(topicAck,  sizeof(topicAck),  "gateopener/%s/ack",  netId);

  esp_mqtt_client_config_t cfg = {};
  cfg.broker.address.uri = MQTT_URI;
  cfg.credentials.client_id = mqttClientId;
  cfg.session.keepalive = 30;
  cfg.session.protocol_ver = MQTT_PROTOCOL_V_3_1_1;
  cfg.buffer.size = 512;            // ההודעות שלנו קטנות - חוסכים זיכרון
  mqttClient = esp_mqtt_client_init(&cfg);
  if (mqttClient == nullptr) {
    Serial.println("MQTT: init failed");
    return;
  }
  esp_mqtt_client_register_event(mqttClient, (esp_mqtt_event_id_t)ESP_EVENT_ANY_ID, onMqttEvent, nullptr);
  esp_mqtt_client_start(mqttClient);
  Serial.println("MQTT: client started");
}

// טוען את המפתח הקבוע (NET_ID_FIXED / NET_KEY_FIXED)
void loadNetKey() {
  const char* id = NET_ID_FIXED;
  const char* key = NET_KEY_FIXED;
  hasNetKey = false;
  if (strlen(id) == NET_ID_LEN && strlen(key) == 2 * NET_KEY_LEN
      && isLowerHex(id, NET_ID_LEN)
      && hexToBytes(key, netKey, NET_KEY_LEN)) {
    strcpy(netId, id);
    hasNetKey = true;
  }
}

int netState() {                    // 2 = UP, 1 = DOWN, 0 = NOKEY
  if (!hasNetKey) return 0;
  return mqttConnected ? 2 : 1;
}
void sendNetState() {
  int s = netState();
  lastNetReported = s;
  if (s == 2)      SerialBT.println("NET_STATE UP");
  else if (s == 1) SerialBT.println("NET_STATE DOWN");
  else             SerialBT.println("NET_STATE NOKEY");
}

// NET_KEY=<id>:<keyhex> מהבלוטוס
void handleNetKey(const String& v) {
  // פורמט קשיח: 16 hex + ':' + 64 hex
  if (v.length() != NET_ID_LEN + 1 + 2 * NET_KEY_LEN || v[NET_ID_LEN] != ':'
      || !isLowerHex(v.c_str(), NET_ID_LEN)
      || !isLowerHex(v.c_str() + NET_ID_LEN + 1, 2 * NET_KEY_LEN)) {
    SerialBT.println("KEY_BAD");
    return;
  }
  char id[NET_ID_LEN + 1];
  memcpy(id, v.c_str(), NET_ID_LEN);
  id[NET_ID_LEN] = 0;
  uint8_t key[NET_KEY_LEN];
  hexToBytes(v.c_str() + NET_ID_LEN + 1, key, NET_KEY_LEN);

  // משווים למפתח הקבוע - לא שומרים כלום
  bool same = hasNetKey && strcmp(id, netId) == 0 && constTimeEq(key, netKey, NET_KEY_LEN);
  if (same) {
    SerialBT.println("KEY_OK");
  } else {
    Serial.println("NET key differs from the fixed key (old app?).");
    SerialBT.println("KEY_LOCKED");
  }
  memset(key, 0, sizeof(key));
}

// טיפול בהודעה אחת מה-MQTT (רץ ב-loop)
void handleMqttMsg(uint8_t kind, const char* payload) {
  if (kind == MSG_REQ) {
    // <cnonce> = 16 hex
    if (strlen(payload) != 16 || !isLowerHex(payload, 16)) return;
    uint8_t rnd[16];
    esp_fill_random(rnd, sizeof(rnd));
    bytesToHex(rnd, 16, activeNonce);     // 32 תווי hex
    nonceValid = true;
    nonceExpiryMs = millis() + NONCE_MS;
    char out[16 + 1 + 32 + 1];
    snprintf(out, sizeof(out), "%s:%s", payload, activeNonce);
    if (mqttClient) esp_mqtt_client_publish(mqttClient, topicChal, out, 0, 0, 0);
    Serial.println("NET: challenge sent");
  } else if (kind == MSG_OPEN) {
    // <snonce 32>:<mac 64>
    if (strlen(payload) != 32 + 1 + 64 || payload[32] != ':') return;
    if (!nonceValid || (long)(millis() - nonceExpiryMs) >= 0) return;   // אין אתגר פעיל
    if (memcmp(payload, activeNonce, 32) != 0) return;                 // אתגר לא מוכר
    nonceValid = false;                   // חד-פעמי: מוחקים לפני הבדיקה

    char msg[5 + 32 + 1];
    snprintf(msg, sizeof(msg), "OPEN:%s", activeNonce);
    uint8_t expect[32], got[32];
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    bool ok = md != nullptr
              && mbedtls_md_hmac(md, netKey, NET_KEY_LEN, (const unsigned char*)msg, strlen(msg), expect) == 0
              && hexToBytes(payload + 33, got, 32)
              && constTimeEq(expect, got, 32);

    char ack[32 + 8];
    snprintf(ack, sizeof(ack), "%s:%s", activeNonce, ok ? "OK" : "DENIED");
    if (ok) {
      Serial.println("NET: valid code -> OPEN");
      startPulse();
    } else {
      Serial.println("NET: wrong code -> DENIED");
    }
    if (mqttClient) esp_mqtt_client_publish(mqttClient, topicAck, ack, 0, 0, 0);
  }
}

void printBtMac() {
  const uint8_t* mac = esp_bt_dev_get_address();
  if (mac == nullptr) {
    Serial.println("Bluetooth MAC not available yet.");
    return;
  }
  char buf[18];
  sprintf(buf, "%02X:%02X:%02X:%02X:%02X:%02X",
          mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  Serial.print("Bluetooth MAC address: ");
  Serial.println(buf);
}

void startPulse() {
  digitalWrite(OUTPUT_PIN, HIGH);   // 3.3V על P4 (הלוגי)
  digitalWrite(LED_PIN, HIGH);      // ה-LED על P12 נדלק יחד איתו
  pulseActive = true;
  pulseEndMs = millis() + PULSE_MS;
  Serial.println("OPEN -> P4 + P12 HIGH (3.3V) for 5s");
  SerialBT.println("OPENING");      // חיווי חזרה לאפליקציה
}

// מתחיל חיבור לרשת (בלי לחכות - הבדיקה אם הצליח נעשית ב-loop)
void wifiBegin(const String& ssid, const String& pass) {
  WiFi.disconnect();                // עוצרים חיבור/ניסיון קודם
  gotIpEvent = false;
  if (pass.length() > 0) WiFi.begin(ssid.c_str(), pass.c_str());
  else                   WiFi.begin(ssid.c_str());   // רשת פתוחה בלי סיסמה
}

// שולח לאפליקציה את מצב ה-WiFi
void sendWifiState() {
  if (wifiTesting) {
    SerialBT.print("WIFI_CONNECTING ");
    SerialBT.println(pendingSsid);
  } else if (WiFi.status() == WL_CONNECTED) {
    SerialBT.print("WIFI_STATE UP ");
    SerialBT.print(WiFi.localIP().toString());
    SerialBT.print(' ');
    SerialBT.println(WiFi.SSID());
  } else if (savedSsid.length() > 0) {
    SerialBT.print("WIFI_STATE DOWN ");
    SerialBT.println(savedSsid);
  } else {
    SerialBT.println("WIFI_STATE NONE");
  }
  sendNetState();                   // ואחריו מצב האינטרנט (MQTT)
}

// מתחיל בדיקה של רשת חדשה שהגיעה מהאפליקציה
void startWifiTest() {
  wifiTesting = true;
  wifiTestEndMs = millis() + WIFI_TEST_MS;
  Serial.print("WiFi: trying to connect to ");
  Serial.println(pendingSsid);            // את הסיסמה לא מדפיסים
  SerialBT.print("WIFI_CONNECTING ");
  SerialBT.println(pendingSsid);
  wifiBegin(pendingSsid, pendingPass);
}

// טיפול בשורה אחת שהגיעה מהבלוטוס
void handleLine(const String& line) {
  if (line.startsWith("WIFI_SSID=")) {
    pendingSsid = line.substring(10);
    return;
  }
  if (line.startsWith("WIFI_PASS=")) {
    if (pendingSsid.length() == 0) {      // סיסמה בלי שם רשת - מתעלמים
      SerialBT.println("WIFI_FAIL ");
      return;
    }
    pendingPass = line.substring(10);
    startWifiTest();
    return;
  }
  if (line.startsWith("NET_KEY=")) {
    handleNetKey(line.substring(8));
    return;
  }

  String cmd = line;
  cmd.trim();
  if (cmd.equalsIgnoreCase("OPEN")) {     // רק השורה OPEN בדיוק פותחת
    Serial.println("Received: OPEN");
    startPulse();
  } else if (cmd.equalsIgnoreCase("WIFI_STATUS")) {
    sendWifiState();
  }
}

void setup() {
  Serial.begin(115200);

  pinMode(OUTPUT_PIN, OUTPUT);
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(OUTPUT_PIN, LOW);    // מוודאים שמתחילים ב-0V
  digitalWrite(LED_PIN, LOW);       // ה-LED מכובה בהתחלה

  SerialBT.begin(BT_DEVICE_NAME);   // מפעיל בלוטוס בשם הזה
  delay(300);

  Serial.println();
  Serial.println("ESP32 Gate Opener ready.");
  Serial.print("Device name: ");
  Serial.println(BT_DEVICE_NAME);
  printBtMac();   // <-- מכאן לוקחים את ה-MAC לאפליקציה

  // --- WiFi: טוענים את רשת ברירת המחדל ומתחברים אליה ---
  prefs.begin("gate", false);
  savedSsid = prefs.getString("ssid", "");
  savedPass = prefs.getString("pass", "");

  // --- פתיחה דרך האינטרנט: טוענים את המפתח הקבוע ---
  mqttQueue = xQueueCreate(4, sizeof(MqttMsg));
  loadNetKey();
  Serial.println(hasNetKey ? "NET: fixed key loaded." : "NET: fixed key is invalid (check NET_ID_FIXED / NET_KEY_FIXED).");

  WiFi.persistent(false);           // את הרשת שומרים בעצמנו, רק אחרי חיבור מוצלח
  WiFi.onEvent(onWifiGotIp, ARDUINO_EVENT_WIFI_STA_GOT_IP);
  WiFi.mode(WIFI_STA);

  if (savedSsid.length() > 0) {
    Serial.print("WiFi: connecting to saved network ");
    Serial.println(savedSsid);
    wifiBegin(savedSsid, savedPass);
  } else {
    Serial.println("WiFi: no saved network (set one from the app).");
  }
  lastRetryMs = millis();
}

void loop() {
  // ---- קריאת פקודות מהבלוטוס, שורה אחרי שורה ----
  while (SerialBT.available()) {
    char c = (char)SerialBT.read();
    if (c == '\r') continue;
    if (c == '\n') {
      if (!lineOverflow && lineBuf.length() > 0) handleLine(lineBuf);
      lineBuf = "";
      lineOverflow = false;
      continue;
    }
    if (lineBuf.length() < BT_LINE_MAX) lineBuf += c;
    else lineOverflow = true;       // שורה ארוכה מדי - זורקים אותה
  }
  // הטלפון התנתק באמצע שורה? מנקים, כדי שלא תתערבב עם הפקודה הבאה
  if (!SerialBT.hasClient() && (lineBuf.length() > 0 || lineOverflow)) {
    lineBuf = "";
    lineOverflow = false;
  }

  // ---- כיבוי הפין אחרי 5 שניות (בלי delay, כדי לא לתקוע את הקוד) ----
  if (pulseActive && (long)(millis() - pulseEndMs) >= 0) {
    digitalWrite(OUTPUT_PIN, LOW);  // 0V על P4
    digitalWrite(LED_PIN, LOW);     // ה-LED נכבה
    pulseActive = false;
    Serial.println("P4 + P12 LOW (0V) - done");
    SerialBT.println("CLOSED");
  }

  // ---- בדיקת רשת חדשה שהגיעה מהאפליקציה ----
  if (wifiTesting) {
    if (gotIpEvent && WiFi.status() == WL_CONNECTED) {
      // הצליח -> שומרים כרשת ברירת המחדל
      savedSsid = pendingSsid;
      savedPass = pendingPass;
      prefs.putString("ssid", savedSsid);
      prefs.putString("pass", savedPass);
      wifiTesting = false;
      pendingSsid = "";
      pendingPass = "";
      lastRetryMs = millis();
      Serial.print("WiFi: connected and saved as default. IP: ");
      Serial.println(WiFi.localIP());
      SerialBT.print("WIFI_OK ");
      SerialBT.print(WiFi.localIP().toString());
      SerialBT.print(' ');
      SerialBT.println(savedSsid);
    } else if ((long)(millis() - wifiTestEndMs) >= 0) {
      // לא הצליח -> לא שומרים, וחוזרים לרשת השמורה הקודמת (אם יש)
      wifiTesting = false;
      Serial.println("WiFi: connect failed, network not saved.");
      SerialBT.print("WIFI_FAIL ");
      SerialBT.println(pendingSsid);
      pendingSsid = "";
      pendingPass = "";
      if (savedSsid.length() > 0) wifiBegin(savedSsid, savedPass);
      else WiFi.disconnect();
      lastRetryMs = millis();
    }
  }
  // ---- הרשת השמורה לא מחוברת? מנסים שוב כל חצי דקה ----
  else if (savedSsid.length() > 0 && WiFi.status() != WL_CONNECTED
           && millis() - lastRetryMs >= WIFI_RETRY_MS) {
    lastRetryMs = millis();
    wifiBegin(savedSsid, savedPass);
  }

  // ---- MQTT: מפעילים רק כשיש מפתח וה-WiFi קיבל IP לפחות פעם אחת ----
  if (mqttClient == nullptr && hasNetKey && wifiEverGotIp) {
    mqttStartClient();              // אחר כך esp-mqtt מתחבר מחדש לבד
  }

  // ---- הודעות שהגיעו מה-MQTT ----
  MqttMsg m;
  while (mqttQueue && xQueueReceive(mqttQueue, &m, 0) == pdTRUE) {
    handleMqttMsg(m.kind, m.payload);
  }
  if (nonceValid && (long)(millis() - nonceExpiryMs) >= 0) nonceValid = false;   // פג תוקף

  // ---- מצב האינטרנט השתנה? מעדכנים את האפליקציה אם היא מחוברת ----
  if (SerialBT.hasClient() && lastNetReported >= 0 && netState() != lastNetReported) {
    sendNetState();
  }
}
