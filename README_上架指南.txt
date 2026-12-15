ziszzzis00｜V3 網站上架指南（免 R2 圖片網址版）
==============================================

本版延續原本粉綠、奶油粉設計，並保留管理員登入、登出、Session、D1 資料庫、作品分類、配色設定及作品管理功能。

本版不使用 Cloudflare R2，也不需要綁定 Cloudflare 付款方式。

一、目前網站架構
- GitHub：ziszzzis00-lang/ziszzzis00
- Cloudflare Pages：ziszzzis00.pages.dev
- D1 資料庫：ziszzzis00-db
- Pages Functions 的 D1 綁定名稱：DB
- 管理員帳號及密碼：由 Cloudflare Production Secrets 的 ADMIN_USERNAME、ADMIN_PASSWORD 提供
- 圖片：使用外部圖床提供的公開 HTTPS 圖片直連網址，網址存入既有 D1 works.image_key 欄位

二、更新既有網站時
1. 更新 repository 根目錄的 index.html。
2. 更新 functions/api/[[path]].js。
3. 本次不需修改 migrations/0001_init.sql。
4. 不要刪除或重建 ziszzzis00-db。
5. 不要重新執行 SQL Migration。
6. 不要刪除 ADMIN_USERNAME、ADMIN_PASSWORD。
7. 不需要新增 ARCHIVE_BUCKET，也不要啟用 R2。
8. GitHub main 分支更新後，Cloudflare Pages 會自動部署。

三、圖片使用方式
1. 先將圖片上傳到允許公開顯示及外部網站引用的圖片託管服務。
2. 複製圖片的公開 HTTPS「直連網址」（通常網址會直接開啟圖片檔）。
3. 管理員登入作品集，按「新增作品」。
4. 將圖片直連網址貼入「圖片網址」欄位，再填作品名稱及選擇主題。
5. 按「加入作品牆」。
6. 可在「編輯作品」中更換圖片網址；刪除作品只會刪除作品資料，不會刪除外部圖床上的原圖。

注意：
- 圖床的分享頁面網址不一定是圖片直連網址。
- 圖片必須公開可瀏覽，且使用 HTTPS。
- 外部圖床若禁止熱連結、刪除圖片或更換網址，網站圖片可能無法顯示。
- 請保留原始高畫質圖片備份。
- 頭像也使用公開 HTTPS 圖片直連網址。

四、資料與安全
- settings、works、sessions、login_attempts 都使用既有 D1。
- 登入仍由 Pages Functions 在伺服器端驗證。
- 管理員密碼不可放在 HTML、GitHub 或公開文件。
- 公開訪客只能瀏覽；作品管理 API 仍要求有效管理員 Session。
- 不要把任何密碼、Token 或 Secret 傳給他人。

五、固定首頁文字
首頁已移除原本的兩行介紹標題。其餘個人名稱、個人介紹、標籤及配色仍可透過管理介面調整。
