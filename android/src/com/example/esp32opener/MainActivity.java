package com.example.esp32opener;

import android.app.Activity;
import android.app.AlertDialog;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothSocket;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {

    private static final UUID SPP_UUID = UUID.fromString("00001101-0000-1000-8000-00805F9B34FB");
    private static final int REQ_PERMS = 100;
    private static final int REQ_ENABLE_BT = 200;
    private static final String PREFS = "esp32opener";
    private static final String KEY_MAC = "mac";
    private static final String KEY_LAST_SSID = "last_ssid"; // only the network name; the password is never stored

    private static final String DEFAULT_MAC = Secrets.DEFAULT_MAC;

    // מזהה + מפתח קבועים לפתיחה דרך האינטרנט - אותם ערכים בדיוק כמו בקושחת ה-ESP32.
    // כל מי שיש לו את ה-APK יכול לפתוח. לביטול: משנים כאן ובקושחה ובונים מחדש.
    private static final String NET_ID = Secrets.NET_ID;          // 16 hex - identifies this gate on the broker
    private static final String NET_KEY_HEX = Secrets.NET_KEY_HEX;    // 64 hex - HMAC secret
    private static final int REMOTE_TIMEOUT_MS = 20000;
    private static final int FW_CHECK_MS = 2500;
    private static final int WIFI_RESULT_TIMEOUT_MS = 30000;

    private TextView macLabel;
    private TextView wifiLabel;
    private TextView netLabel;
    private Button connectBtn;
    private Button openBtn;
    private TextView statusText;

    private SharedPreferences prefs;
    private volatile BluetoothSocket socket;
    private volatile OutputStream outStream;
    private final ExecutorService btWriter = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private volatile boolean destroyed = false;

    // state below is touched on the UI thread only
    private boolean espAnswered = false;     // a WIFI_STATE/WIFI_CONNECTING line came on this connection (new firmware)
    private String espNetState = null;       // UP / DOWN / NOKEY as reported by the ESP
    private boolean remoteBusy = false;
    private long remoteShownAt = 0;          // when an internet-open status was last shown (so BT messages do not hide it)
    private boolean wifiPending = false;     // credentials sent, waiting for WIFI_OK / WIFI_FAIL
    private Runnable wifiTimeout = null;
    private Runnable fwCheck = null;

    // settings dialog widgets (null when the dialog is closed)
    private TextView dlgWifiStatus;
    private Button dlgWifiBtn;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences(PREFS, Context.MODE_PRIVATE);

        int pad = dp(20);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        root.setGravity(Gravity.CENTER_HORIZONTAL);

        TextView title = new TextView(this);
        title.setText("GATE OPENER");
        title.setTextSize(26);
        title.setGravity(Gravity.CENTER);
        title.setPadding(0, 0, 0, dp(20));
        root.addView(title);

        Button settingsBtn = new Button(this);
        settingsBtn.setText("⚙  Settings");
        root.addView(settingsBtn, wide());

        macLabel = new TextView(this);
        macLabel.setTextSize(15);
        macLabel.setGravity(Gravity.CENTER);
        macLabel.setPadding(0, dp(8), 0, 0);
        root.addView(macLabel, wide());

        wifiLabel = new TextView(this);
        wifiLabel.setTextSize(14);
        wifiLabel.setGravity(Gravity.CENTER);
        wifiLabel.setText("ESP WiFi: unknown (connect Bluetooth)");
        root.addView(wifiLabel, wide());

        netLabel = new TextView(this);
        netLabel.setTextSize(14);
        netLabel.setGravity(Gravity.CENTER);
        netLabel.setPadding(0, 0, 0, dp(8));
        root.addView(netLabel, wide());

        connectBtn = new Button(this);
        connectBtn.setText("Connect");
        root.addView(connectBtn, wide());

        openBtn = new Button(this);
        openBtn.setText("OPEN  (3.3V / 5s)");
        openBtn.setTextSize(20);
        openBtn.setEnabled(false);
        LinearLayout.LayoutParams openLp = wide();
        openLp.topMargin = dp(24);
        openLp.height = dp(90);
        root.addView(openBtn, openLp);

        statusText = new TextView(this);
        statusText.setText("Status: not connected");
        statusText.setTextSize(16);
        statusText.setPadding(0, dp(24), 0, 0);
        statusText.setGravity(Gravity.CENTER);
        root.addView(statusText, wide());

        setContentView(root);

        settingsBtn.setOnClickListener(v -> showSettingsDialog());
        connectBtn.setOnClickListener(v -> startConnectFlow());
        openBtn.setOnClickListener(v -> sendOpen());

        refreshMacLabel();
        refreshNetLabel();
        updateOpenBtn();

        // חיבור אוטומטי בפתיחת האפליקציה
        startConnectFlow();
    }

    // המפתח קבוע ב-APK -> פתיחה דרך האינטרנט תמיד אפשרית (אין שלב צימוד)
    private boolean isPaired() { return true; }

    // ---------- מסך הגדרות ----------
    private void showSettingsDialog() {
        int p = dp(20);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(p, p / 2, p, 0);

        // --- Bluetooth MAC ---
        box.addView(sectionTitle("Bluetooth MAC"), wide());
        final EditText macInput = new EditText(this);
        macInput.setHint("AA:BB:CC:DD:EE:FF");
        macInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS);
        macInput.setSingleLine(true);
        macInput.setText(getSavedMac());
        box.addView(macInput, wide());
        Button macSave = new Button(this);
        macSave.setText("SAVE");
        box.addView(macSave, wide());
        TextView macHint = new TextView(this);
        macHint.setText("Default: " + DEFAULT_MAC);
        box.addView(macHint, wide());

        // --- ESP WiFi ---
        TextView wifiTitle = sectionTitle("ESP WiFi");
        wifiTitle.setPadding(0, dp(24), 0, 0);
        box.addView(wifiTitle, wide());
        final EditText ssidInput = new EditText(this);
        ssidInput.setHint("WiFi name (SSID)");
        ssidInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        ssidInput.setSingleLine(true);
        ssidInput.setText(prefs.getString(KEY_LAST_SSID, ""));
        box.addView(ssidInput, wide());
        final EditText passInput = new EditText(this);
        passInput.setHint("WiFi password (empty = open network)");
        passInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        passInput.setSingleLine(true);
        box.addView(passInput, wide());
        final Button wifiBtn = new Button(this);
        wifiBtn.setText("CONNECT ESP TO WIFI");
        box.addView(wifiBtn, wide());
        final TextView wifiStatus = new TextView(this);
        wifiStatus.setPadding(0, dp(8), 0, dp(8));
        wifiStatus.setText(wifiPending ? "waiting for the ESP..." : wifiLabel.getText());
        box.addView(wifiStatus, wide());

        ScrollView scroll = new ScrollView(this);
        scroll.addView(box);

        dlgWifiStatus = wifiStatus;
        dlgWifiBtn = wifiBtn;
        wifiBtn.setEnabled(!wifiPending && fwCheck == null);

        AlertDialog dlg = new AlertDialog.Builder(this)
                .setTitle("Settings")
                .setView(scroll)
                .setNegativeButton("Close", null)
                .create();
        dlg.setOnDismissListener(d -> {
            if (dlgWifiStatus == wifiStatus) { dlgWifiStatus = null; dlgWifiBtn = null; }
        });

        macSave.setOnClickListener(v -> {
            String mac = macInput.getText().toString().trim().toUpperCase();
            if (!BluetoothAdapter.checkBluetoothAddress(mac)) {
                toast("Invalid MAC. Format: AA:BB:CC:DD:EE:FF");
                return;
            }
            boolean changed = !mac.equals(getSavedMac());
            prefs.edit().putString(KEY_MAC, mac).apply();
            refreshMacLabel();
            toast("MAC saved");
            if (changed && socket != null) {      // מחוברים ל-ESP אחר -> מתנתקים ומתחברים לחדש
                closeSocket();
                onBtDisconnected("reconnecting to " + mac + "...");
            }
            startConnectFlow();   // מנסה להתחבר מיד עם ה-MAC החדש
        });

        wifiBtn.setOnClickListener(v -> onWifiConnectClicked(
                ssidInput.getText().toString(), passInput.getText().toString()));

        dlg.show();
    }

    private TextView sectionTitle(String s) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(18);
        return t;
    }

    private String getSavedMac() {
        String m = prefs.getString(KEY_MAC, "");
        return m.isEmpty() ? DEFAULT_MAC : m;
    }

    private void refreshMacLabel() {
        macLabel.setText("MAC: " + getSavedMac());
    }

    private void refreshNetLabel() {
        String s = "Internet open: ready";
        if ("UP".equals(espNetState)) s += " - ESP online";
        else if ("DOWN".equals(espNetState)) s += " - ESP not on the internet";
        netLabel.setText(s);
    }

    // ---------- WiFi ל-ESP ----------
    private void onWifiConnectClicked(String ssidRaw, String passRaw) {
        if (!isConnected()) { setDlgWifi("connect to the ESP over Bluetooth first"); return; }
        final String ssid = ssidRaw.replace("\r", "").replace("\n", "");
        final String pass = passRaw.replace("\r", "").replace("\n", "");
        int ssidBytes = ssid.getBytes(StandardCharsets.UTF_8).length;
        if (ssidBytes == 0) { setDlgWifi("enter the WiFi name"); return; }
        if (ssidBytes > 32) { setDlgWifi("WiFi name too long (max 32 bytes)"); return; }
        int passBytes = pass.getBytes(StandardCharsets.UTF_8).length;
        if (!pass.isEmpty() && (pass.length() < 8 || passBytes > 63)) {
            setDlgWifi("password must be 8-63 characters (or empty for an open network)");
            return;
        }
        prefs.edit().putString(KEY_LAST_SSID, ssid).apply();

        if (espAnswered) { sendWifiCredentials(ssid, pass); return; }

        // לא בטוחים שזו הקושחה החדשה -> קודם שואלים, ורק אם ענתה שולחים את הסיסמה
        final BluetoothSocket s = socket;
        setDlgWifi("checking the ESP firmware...");
        setDlgWifiBtnEnabled(false);
        sendBt("WIFI_STATUS\n");
        fwCheck = () -> {
            fwCheck = null;
            if (espAnswered && socket == s && isConnected()) {
                sendWifiCredentials(ssid, pass);
            } else {
                setDlgWifiBtnEnabled(true);
                setDlgWifi(socket == s && isConnected()
                        ? "ESP did not answer - upload the new firmware to the ESP32"
                        : "Bluetooth disconnected - reconnect and try again");
            }
        };
        ui.postDelayed(fwCheck, FW_CHECK_MS);
    }

    private void sendWifiCredentials(String ssid, String pass) {
        wifiPending = true;
        setDlgWifiBtnEnabled(false);
        setDlgWifi("sending to the ESP...");
        sendBt("WIFI_SSID=" + ssid + "\nWIFI_PASS=" + pass + "\n");
        if (wifiTimeout != null) ui.removeCallbacks(wifiTimeout);
        wifiTimeout = () -> {
            wifiTimeout = null;
            if (!wifiPending) return;
            wifiPending = false;
            setDlgWifiBtnEnabled(true);
            setDlgWifi("no answer from the ESP (30 s) - check Bluetooth and try again");
        };
        ui.postDelayed(wifiTimeout, WIFI_RESULT_TIMEOUT_MS);
    }

    private void finishWifiPending(String msg) {
        if (wifiTimeout != null) { ui.removeCallbacks(wifiTimeout); wifiTimeout = null; }
        boolean was = wifiPending;
        wifiPending = false;
        setDlgWifiBtnEnabled(fwCheck == null);
        if (was) setDlgWifi(msg);
    }

    private void setDlgWifi(String s) { if (dlgWifiStatus != null) dlgWifiStatus.setText(s); }
    private void setDlgWifiBtnEnabled(boolean e) { if (dlgWifiBtn != null) dlgWifiBtn.setEnabled(e); }

    // ---------- זרימת חיבור אחת: הרשאות -> הדלקת בלוטוס -> חיבור ----------
    private void startConnectFlow() {
        if (isConnected()) return;   // כבר מחובר

        final String mac = getSavedMac();
        if (!BluetoothAdapter.checkBluetoothAddress(mac)) {
            setStatus("set a MAC in Settings");
            return;
        }

        // 1. הרשאות (אנדרואיד 12+)
        if (Build.VERSION.SDK_INT >= 31) {
            boolean needConnect = checkSelfPermission("android.permission.BLUETOOTH_CONNECT")
                    != PackageManager.PERMISSION_GRANTED;
            boolean needScan = checkSelfPermission("android.permission.BLUETOOTH_SCAN")
                    != PackageManager.PERMISSION_GRANTED;
            if (needConnect || needScan) {
                requestPermissions(new String[]{
                        "android.permission.BLUETOOTH_CONNECT",
                        "android.permission.BLUETOOTH_SCAN"}, REQ_PERMS);
                return;   // נמשיך ב-onRequestPermissionsResult
            }
        }

        BluetoothAdapter adapter = BluetoothAdapter.getDefaultAdapter();
        if (adapter == null) { setStatus("no Bluetooth on this phone"); return; }

        // 2. אם בלוטוס כבוי - מבקשים להדליק ואז ממשיכים
        if (!adapter.isEnabled()) {
            setStatus("turning Bluetooth on...");
            try {
                startActivityForResult(new Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE), REQ_ENABLE_BT);
            } catch (Exception e) {
                setStatus("please turn on Bluetooth manually");
            }
            return;   // נמשיך ב-onActivityResult
        }

        // 3. מחוברים
        connect(adapter, mac);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_PERMS) {
            boolean ok = grantResults.length > 0;
            for (int r : grantResults) if (r != PackageManager.PERMISSION_GRANTED) ok = false;
            if (ok) startConnectFlow();
            else setStatus("missing Bluetooth permissions");
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_ENABLE_BT) {
            if (resultCode == Activity.RESULT_OK) startConnectFlow();   // בלוטוס נדלק -> מתחברים
            else setStatus("Bluetooth was not enabled");
        }
    }

    // ---------- חיבור בפועל ----------
    private void connect(final BluetoothAdapter adapter, final String mac) {
        setStatus("connecting...");
        connectBtn.setEnabled(false);
        new Thread(() -> {
            BluetoothSocket s = null;
            try {
                closeSocket();
                BluetoothDevice device = adapter.getRemoteDevice(mac);
                adapter.cancelDiscovery();
                s = device.createRfcommSocketToServiceRecord(SPP_UUID);
                s.connect();
                if (destroyed) { s.close(); return; }   // האפליקציה נסגרה בינתיים - משחררים את ה-ESP
                final BluetoothSocket connected = s;
                synchronized (this) {
                    socket = s;
                    outStream = s.getOutputStream();
                }
                startReader(s);
                runOnUiThread(() -> {
                    if (destroyed || socket != connected) return;
                    espAnswered = false;
                    espNetState = null;
                    setStatus("connected to " + mac);
                    connectBtn.setEnabled(true);
                    updateOpenBtn();
                    refreshNetLabel();
                    toast("Connected");
                    // מצב ה-WiFi + המפתח לפתיחה דרך האינטרנט
                    sendBt("WIFI_STATUS\n" + "NET_KEY=" + NET_ID + ":" + NET_KEY_HEX + "\n");
                });
            } catch (Exception e) {
                if (s != null) { try { s.close(); } catch (Exception ignored) {} }
                if (destroyed) return;
                runOnUiThread(() -> {
                    // לא מסתירים הודעה של פתיחה דרך האינטרנט שרצה / הוצגה הרגע
                    boolean remoteMsg = remoteBusy || System.currentTimeMillis() - remoteShownAt < 20000;
                    if (!isPaired()) setStatus("connect failed: " + e.getMessage());
                    else if (!remoteMsg) setStatus("Bluetooth not in range - OPEN works via internet");
                    connectBtn.setEnabled(true);
                    updateOpenBtn();
                });
            }
        }).start();
    }

    // קורא שורות מה-ESP (thread משלו לכל חיבור)
    private void startReader(final BluetoothSocket s) {
        new Thread(() -> {
            try {
                BufferedReader r = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                String line;
                while ((line = r.readLine()) != null) {
                    final String l = line.trim();
                    if (l.isEmpty()) continue;
                    runOnUiThread(() -> { if (socket == s) handleEspLine(l); });
                }
            } catch (Exception ignored) {
            }
            // החיבור נפל - רק אם זה עדיין החיבור הנוכחי (reader ישן לא סוגר חיבור חדש)
            boolean current;
            synchronized (MainActivity.this) {
                current = socket == s;
                if (current) closeSocket();
            }
            if (current) runOnUiThread(() -> onBtDisconnected("Bluetooth disconnected"));
        }, "bt-reader").start();
    }

    private void onBtDisconnected(String status) {
        espAnswered = false;
        espNetState = null;
        if (fwCheck != null) { ui.removeCallbacks(fwCheck); fwCheck.run(); }
        if (wifiPending) finishWifiPending("Bluetooth disconnected - result unknown");
        setStatus(isPaired() ? status + " - OPEN works via internet" : status);
        wifiLabel.setText("ESP WiFi: unknown (connect Bluetooth)");
        refreshNetLabel();
        updateOpenBtn();
    }

    // ---------- שורות שמגיעות מה-ESP ----------
    private void handleEspLine(String l) {
        if (l.equals("OPENING")) {
            setStatus("gate opening (3.3V for 5s)");
        } else if (l.equals("CLOSED")) {
            setStatus("done - pulse finished");
        } else if (l.startsWith("WIFI_STATE")) {
            espAnswered = true;
            String rest = l.substring(10).trim();
            if (rest.startsWith("UP ")) {
                String[] p = splitIpSsid(rest.substring(3));
                wifiLabel.setText("ESP WiFi: connected to " + p[1] + " (" + p[0] + ")");
            } else if (rest.startsWith("DOWN")) {
                wifiLabel.setText("ESP WiFi: not connected (saved: " + rest.substring(4).trim() + ")");
            } else {
                wifiLabel.setText("ESP WiFi: not set up");
            }
            if (!wifiPending && dlgWifiStatus != null && fwCheck == null) setDlgWifi(wifiLabel.getText().toString());
        } else if (l.startsWith("WIFI_CONNECTING")) {
            espAnswered = true;
            String ssid = l.substring(15).trim();
            wifiLabel.setText("ESP WiFi: connecting to " + ssid + "...");
            if (wifiPending) setDlgWifi("ESP is connecting to " + ssid + "...");
        } else if (l.startsWith("WIFI_OK")) {
            espAnswered = true;
            String[] p = splitIpSsid(l.substring(7).trim());
            wifiLabel.setText("ESP WiFi: connected to " + p[1] + " (" + p[0] + ")");
            finishWifiPending("connected to " + p[1] + ", saved as default");
        } else if (l.startsWith("WIFI_FAIL")) {
            espAnswered = true;
            finishWifiPending("failed - check name/password; ESP32 supports 2.4GHz only");
            sendBt("WIFI_STATUS\n");   // מרעננים את מצב ה-WiFi האמיתי
        } else if (l.startsWith("NET_STATE")) {
            espNetState = l.substring(9).trim();
            refreshNetLabel();
        } else if (l.equals("KEY_OK")) {
            refreshNetLabel();
            updateOpenBtn();
        } else if (l.equals("KEY_LOCKED")) {
            refreshNetLabel();
            updateOpenBtn();
            new AlertDialog.Builder(this)
                    .setTitle("Internet open not set up")
                    .setMessage("The ESP has a different key.\n\n"
                            + "Upload the latest firmware to the ESP32.")
                    .setPositiveButton("OK", null)
                    .show();
        }
    }

    // "<ip> <ssid with spaces>" -> {ip, ssid}
    private static String[] splitIpSsid(String s) {
        int i = s.indexOf(' ');
        if (i < 0) return new String[]{s, ""};
        return new String[]{s.substring(0, i), s.substring(i + 1)};
    }

    private boolean isConnected() {
        BluetoothSocket s = socket;
        return s != null && s.isConnected();
    }

    private void updateOpenBtn() {
        openBtn.setEnabled(!remoteBusy && (isConnected() || isPaired()));
    }

    // כל הכתיבות לבלוטוס עוברות דרך thread אחד, כדי לשמור על הסדר
    private void sendBt(final String text) {
        final BluetoothSocket s = socket;
        final OutputStream out = outStream;
        if (destroyed || s == null || out == null) return;
        btWriter.execute(() -> {
            try {
                out.write(text.getBytes(StandardCharsets.UTF_8));
                out.flush();
            } catch (Exception e) {
                boolean current;
                synchronized (MainActivity.this) {
                    current = socket == s;
                    if (current) closeSocket();
                }
                if (current) runOnUiThread(() -> onBtDisconnected("send failed: " + e.getMessage()));
            }
        });
    }

    // ---------- שליחת OPEN ----------
    private void sendOpen() {
        if (isConnected()) {
            sendBt("OPEN\n");
            setStatus("sent OPEN (3.3V for 5s)");
            return;
        }
        if (!isPaired()) { toast("Not connected"); updateOpenBtn(); return; }

        // פתיחה דרך האינטרנט
        final String id = NET_ID;
        final byte[] key = RemoteOpener.fromHex(NET_KEY_HEX);
        remoteBusy = true;
        updateOpenBtn();
        setStatus("opening via internet...");
        new Thread(() -> {
            final String r = RemoteOpener.open(RemoteOpener.HOST, RemoteOpener.PORT, id, key, REMOTE_TIMEOUT_MS);
            runOnUiThread(() -> {
                remoteBusy = false;
                remoteShownAt = System.currentTimeMillis();
                updateOpenBtn();
                if (RemoteOpener.OK.equals(r)) {
                    toast("Gate opened");
                    setStatus("gate opened via internet");
                } else if (RemoteOpener.DENIED.equals(r)) {
                    setStatus("the gate rejected the code - upload the latest firmware to the ESP32");
                } else if (RemoteOpener.TIMEOUT.equals(r)) {
                    setStatus("no answer from the gate (ESP offline or no internet)");
                } else {
                    String why = r.substring(RemoteOpener.ERROR.length());
                    if (why.length() > 80) why = why.substring(0, 80);
                    setStatus("internet open failed - check the phone's internet and try again\n" + why);
                }
            });
        }).start();
    }

    private synchronized void closeSocket() {
        try { if (outStream != null) outStream.close(); } catch (Exception ignored) {}
        try { if (socket != null) socket.close(); } catch (Exception ignored) {}
        outStream = null;
        socket = null;
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        super.onDestroy();
        ui.removeCallbacksAndMessages(null);
        closeSocket();
        btWriter.shutdown();
    }

    // ---------- עזר ----------
    private void setStatus(String s) { statusText.setText("Status: " + s); }
    private void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); }
    private int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density); }
    private LinearLayout.LayoutParams wide() {
        return new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }
}
