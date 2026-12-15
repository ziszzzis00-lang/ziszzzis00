ziszzzis00｜網站上架指南
========================

這份專案保留原本「my little archive」的視覺風格，並加入：
- 公開瀏覽、管理員登入與登出
- 伺服器端帳密驗證（帳密不寫進前端 HTML）
- HttpOnly / Secure / SameSite session cookie
- 登入失敗次數限制
- D1 儲存網站設定、作品資料與登入 session
- R2 儲存圖片，手機與其他裝置看到同一份作品
- 只有登入管理員才能新增、刪除、修改作品（名稱、圖片、分類、比例）與設定

重要：此資料夾尚未部署，也尚未連接你的 Cloudflare 帳戶。完成以下步驟後才會有正式網址。

A. 先建立 Cloudflare 帳戶
1. 前往 https://dash.cloudflare.com/ 建立／登入帳戶。
2. 左側選 Workers & Pages。
3. 建立一個 GitHub repository，名稱使用 ziszzzis00。
4. 把本資料夾內所有檔案上傳到 repository 根目錄（index.html、functions/、migrations/）。
   注意：必須保留 functions 資料夾結構。不要只上傳 index.html。

B. 建立 D1 資料庫
1. Cloudflare Dashboard → Storage & databases → D1 SQL Database → Create。
2. 資料庫名稱可用 ziszzzis00-db。
3. 建立後進入資料庫的 Console。
4. 將 migrations/0001_init.sql 全部內容貼上並執行。

C. 建立 R2 圖片儲存桶
1. Cloudflare Dashboard → R2 Object Storage → Create bucket。
2. 名稱輸入 ziszzzis00-images。
3. 建立即可，不需要公開 bucket；圖片由網站 API 讀取。

D. 建立 Pages 專案
1. Workers & Pages → Create application → Pages → Connect to Git。
2. 選擇你已建立的 GitHub repository：ziszzzis00-lang/ziszzzis00。
3. 專案名稱輸入 ziszzzis00（若可用）。
4. Framework preset 選 None。
5. Build command 填：exit 0
6. Build output directory 填：/
7. 儲存並部署。

E. 綁定 D1 與 R2
1. Pages 專案 → Settings → Bindings。
2. Add → D1 database；Variable name 必須填 DB；選擇 ziszzzis00-db。
3. Add → R2 bucket；Variable name 必須填 ARCHIVE_BUCKET；選擇 ziszzzis00-images。
4. 儲存後重新部署一次，讓 Functions 讀到綁定。

F. 設定管理員帳號密碼（最重要）
1. Pages 專案 → Settings → Variables and Secrets（或 Settings → Environment variables）。
2. 在 Production 新增兩個 Secret：
   ADMIN_USERNAME = 你希望使用的管理員帳號
   ADMIN_PASSWORD = 你重新設定的一組新密碼
3. 不要把密碼放在 index.html、GitHub repository、聊天訊息或公開文件中。
4. 儲存後重新部署。

G. 測試
1. 打開 https://ziszzzis00.pages.dev （若專案名稱可用；若不是，請使用 Cloudflare 顯示的實際 pages.dev 網址）。
2. 一般訪客應只能瀏覽，不能看到編輯按鈕。
3. 點「管理員登入」，輸入在 F 設定的帳密。
4. 登入後測試新增作品、修改個人檔案、分類與配色，並在另一台裝置確認資料同步。

關於網址：你目前選的是「只有網站名稱，尚未購買網域」。ziszzzis00 是專案名稱，不是已註冊的 .com 網域。Cloudflare 會提供 pages.dev 免費子網域，實際網址取決於專案名稱是否可用。若想要 ziszzzis00.com，需另外向網域註冊商購買，再到 Cloudflare 綁定。

限制與提醒：
- 圖片單檔上限 8MB。
- 這份版本將作品和設定存在雲端；不會自動匯入舊瀏覽器 localStorage 裡原有的作品。若舊網站已經有作品，請先從舊網站另存原圖，正式網站上線後再登入重新上傳。
- 目前只設計單一管理員帳號。要更換帳密，直接修改 Cloudflare Secret 後重新部署。
- 請先使用全新密碼，不要沿用先前在聊天中貼出的密碼。

Cloudflare 官方說明：
Pages Functions： https://developers.cloudflare.com/pages/functions/get-started/
Pages bindings： https://developers.cloudflare.com/pages/functions/bindings/
靜態網站部署： https://developers.cloudflare.com/pages/framework-guides/deploy-anything/


本次修正版補充：
- 修正個人檔案編輯按鈕的 HTML class，訪客不會看到管理功能按鈕。
- 新增完整作品編輯：可修改作品名稱、分類、比例，也可選擇替換圖片；圖片替換成功後會刪除舊 R2 圖片。
- 新增伺服器端 PUT /api/works 編輯 API，與新增、刪除一樣要求有效管理員 Session。
- 若 ADMIN_USERNAME 或 ADMIN_PASSWORD 尚未設定，登入 API 會拒絕登入，不會允許空白帳密登入。
- 登出 API 增加來源檢查。

安全提醒：
正式上線前，請在 Cloudflare Pages 的 Production Secrets 設定全新的 ADMIN_USERNAME 與 ADMIN_PASSWORD。不要把密碼傳給我，也不要放進 GitHub。
