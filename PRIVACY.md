# WiFiDetect Privacy Policy

Last updated: December 31, 2026

WiFiDetect is made by Zeyan Lin. This policy covers WiFiDetect for iPhone and iPad and WiFiDetect for Mac.

**In short: WiFiDetect collects nothing.** It has no accounts, analytics, advertising or tracking, and contains no third-party code that does. Nothing it measures or shows is sent to the developer or anyone else. Everything stays on your devices and your own network.

## WiFiDetect for iPhone and iPad

- **Wi-Fi network name.** iOS shows the name of the Wi-Fi network only to apps with location access, so WiFiDetect asks for it, and only when you tap Show Name. It reads the network's name and nothing else: it never asks where you are. The name isn't stored, except for the network you sign in to a 4G router on (see Router 4G signal).
- **Your Mac's readings.** To show a Mac's Wi-Fi chart, the app looks for Macs running WiFiDetect on your local network (Bonjour) and connects to the one you choose. It receives that Mac's signal, noise, channel and transmit rate, which it keeps in memory while it runs and never stores.
- **Round trips.** While the This Device page is open, the app times round trips (ICMP echo, "ping") to your router and to 1.1.1.1, a public address run by Cloudflare. These packets carry nothing about you or your device. Like any internet traffic, they reach Cloudflare from your network's public IP address. The results are kept in memory for one minute and never stored.
- **Settings.** The page you last had open and whether to look for Macs are saved on the device, in the app's own preferences.

## WiFiDetect for Mac

- **Wi-Fi readings.** Signal, noise and the time of each reading from the last 7 days are kept on the Mac, in ~/Library/Application Support/WiFiDetect/Wi-Fi Readings, never with the network's name. Settings › Wi-Fi deletes them.
- **Traffic monitoring.** A helper that runs as root reads packets on the Mac to list its connections. Connections are kept in memory, are not stored, and go into a capture file only when you save one. Countries and network owners are looked up in a database that comes with the app (DB-IP Lite), not online.
- **HTTP(S) debugging.** The proxy listens only on the Mac itself (127.0.0.1). To read HTTPS, WiFiDetect creates a certificate authority on the Mac; its private key stays in your keychain. HTTPS is decrypted only for the hosts you list. Requests are kept in memory and are not stored, and go into a file only when you export them. An exported file has the cookies, passwords and tokens in its headers and URLs removed unless you choose to keep them; bodies and WebSocket messages are saved as they are. Map Local, Map Remote, Breakpoint and Script rules run on the Mac.
- **App attribution (optional network extension).** Names the app behind each connection. What it sees stays on the Mac.
- **Sharing with iPhone and iPad (off by default).** When you turn it on, the Mac offers its signal, noise, channel and transmit rate on your local network. Anyone on that network can then see them, but never the network's name.
- **Router Flows (off by default).** When you turn it on, the Mac receives flow records your router sends to it on your local network. They are kept in memory and not stored.
- **Settings** and the rules you create are saved in the app's preferences on the Mac.

## On both iPhone, iPad and Mac

- **Bluetooth devices.** The Bluetooth page lists Bluetooth Low Energy devices advertising nearby, with their names, makers and signal strength, and on a Mac also the classic Bluetooth devices connected to it. iOS and macOS ask for Bluetooth access first. Devices are kept in memory while the page is open and forgotten two minutes after they go quiet; nothing is stored or sent anywhere.
- **Router 4G signal (off until you sign in).** If your Wi-Fi router has its own mobile (4G) connection and is a supported make, WiFiDetect can sign in to the router's web page on your local network, with the admin password you enter, and read the router's signal (RSRP, RSRQ, SINR), carrier, cell ID and traffic counters every 5 seconds. The password is kept in your device's keychain and is sent only to the address you gave, and only on the networks you signed in on. To know those again, the app keeps the hardware address of the router or gateway (Mac) or the Wi-Fi network's name (iPhone and iPad, if you've allowed location access) in its own preferences on the device, and sends them nowhere. Sign Out deletes the password and these. Readings are kept in memory for an hour and not stored.

## Crash reports

If you've chosen in your device's settings to share analytics with app developers, Apple may send the developer crash reports for WiFiDetect. Apple handles these under its own privacy policy; they contain no data WiFiDetect collected.

## Children

WiFiDetect collects no information from anyone, including children.

## Changes

If this policy changes, the new version will be posted here with a new date.

## Contact

Questions about this policy or WiFiDetect: zeyanlin@outlook.com, or open an issue at https://github.com/linzeyan/WiFiDetect/issues.

---

# WiFiDetect 隱私權政策

最後更新：2026 年 12 月 31 日

WiFiDetect 由 Zeyan Lin 開發。本政策適用於 iPhone 與 iPad 版的 WiFiDetect，以及 Mac 版的 WiFiDetect。

**簡單來說：WiFiDetect 不蒐集任何資料。** 沒有帳號、分析、廣告或追蹤，也不含會做這些事的第三方程式碼。它量到的、顯示的一切都不會傳給開發者或任何人，全部留在你的裝置與你自己的網路裡。

## iPhone 與 iPad 版

- **Wi-Fi 網路名稱**：iOS 只讓有位置權限的 app 看到 Wi-Fi 網路名稱，所以 WiFiDetect 只在你點「Show Name」時才要求位置權限。它只讀網路名稱，從不讀取你的位置。名稱不會被儲存，只有你登入 4G 路由器時所在的網路例外（見「路由器的 4G 訊號」）。
- **Mac 的讀數**：為了顯示 Mac 的 Wi-Fi 圖表，app 會在區域網路上尋找執行 WiFiDetect 的 Mac（Bonjour），並連到你選的那一台，接收它的訊號、雜訊、頻道與傳輸速率。這些資料只在 app 執行時存在記憶體裡，不會儲存。
- **往返時間**：開著「This Device」頁面時，app 會量測到你的路由器與 1.1.1.1（Cloudflare 營運的公開位址）的往返時間（ICMP echo，即 ping）。這些封包不帶任何關於你或你裝置的資訊；如同所有網際網路流量，它們會從你網路的公開 IP 位址抵達 Cloudflare。結果在記憶體中保留一分鐘，不會儲存。
- **設定**：上次開啟的頁面、是否尋找 Mac，存在裝置上 app 自己的偏好設定裡。

## Mac 版

- **Wi-Fi 讀數**：最近 7 天每筆讀數的訊號、雜訊與時間存在 Mac 上的 ~/Library/Application Support/WiFiDetect/Wi-Fi Readings，從不包含網路名稱。可在 Settings › Wi-Fi 刪除。
- **流量監看**：一個以 root 執行的 helper 在 Mac 上讀取封包，列出連線。連線只存在記憶體裡、不會儲存，只有你存成擷取檔時才寫入檔案。國家與網路業者用 app 內附的資料庫（DB-IP Lite）查詢，不上網查。
- **HTTP(S) 除錯**：proxy 只在 Mac 本機（127.0.0.1）監聽。為了讀取 HTTPS，WiFiDetect 會在 Mac 上建立一個憑證授權單位，私鑰留在你的鑰匙圈裡。只有你列出的主機才會被解密。請求只存在記憶體裡、不會儲存，只有你匯出時才寫入檔案。匯出的檔案會移除標頭與 URL 裡的 cookie、密碼和 token，除非你選擇保留；內文與 WebSocket 訊息照原樣儲存。Map Local、Map Remote、Breakpoint、Script 規則都在 Mac 上執行。
- **App 歸屬（選用的網路延伸功能）**：標出每條連線背後的 app，看到的內容留在 Mac 上。
- **分享給 iPhone 與 iPad（預設關閉）**：開啟後，Mac 會在區域網路上提供它的訊號、雜訊、頻道與傳輸速率，同一網路上的任何人都看得到，但從不包含網路名稱。
- **Router Flows（預設關閉）**：開啟後，Mac 接收路由器在區域網路上傳給它的 flow 紀錄，只存在記憶體裡，不會儲存。
- **設定**與你建立的規則存在 Mac 上 app 的偏好設定裡。

## iPhone、iPad 與 Mac 版共通

- **藍牙裝置**：「藍牙」頁列出附近正在廣播的低功耗藍牙裝置，包括名稱、製造商與訊號強度；Mac 上也會列出已連線的傳統藍牙裝置。iOS 與 macOS 會先詢問藍牙權限。裝置只在頁面開著時存在記憶體裡，停止廣播兩分鐘後就忘掉，不會儲存或傳到任何地方。
- **路由器的 4G 訊號（登入前不會啟用）**：如果你的 Wi-Fi 路由器本身有行動網路（4G）連線、而且是支援的廠牌，WiFiDetect 可以用你輸入的管理員密碼，在區域網路上登入路由器的網頁，每 5 秒讀取路由器的訊號（RSRP、RSRQ、SINR）、電信業者、基地台 ID 與流量計數。密碼存在你裝置的鑰匙圈裡，只會傳到你指定的位址，而且只在你登入過的網路上傳送。為了認出那些網路，app 會把路由器或閘道的硬體位址（Mac），或 Wi-Fi 網路名稱（iPhone 與 iPad，你已允許位置權限時）存在裝置上 app 自己的偏好設定裡，不會傳到任何地方。按「登出」就會刪除密碼與這些紀錄。讀數在記憶體中保留一小時，不會儲存。

## 當機報告

如果你在裝置設定中選擇與 app 開發者分享分析資料，Apple 可能會把 WiFiDetect 的當機報告傳給開發者。這由 Apple 依其隱私權政策處理，其中不含 WiFiDetect 蒐集的資料。

## 兒童

WiFiDetect 不蒐集任何人的資訊，包括兒童。

## 變更

本政策若有變更，新版本會公布在此處並更新日期。

## 聯絡方式

對本政策或 WiFiDetect 有任何問題：zeyanlin@outlook.com，或在 https://github.com/linzeyan/WiFiDetect/issues 開 issue。
