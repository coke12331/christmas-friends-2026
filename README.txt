冬夜星光 · Cloudflare Pages 前后端部署包 (2026-12-12 审查加固版)

目录结构：
- public/index.html        前端主页面（静态 CSS + 同源 vendor 脚本，国内直连零阻塞）
- public/styles.css        预编译静态 Tailwind CSS
- public/pale-embers.mp3   背景原曲
- public/vendor/           本地化 Three.js / Lucide / Confetti
- public/_worker.js        Cloudflare Pages 后端（拆分 KV Key 防并发互覆、PBKDF2、限流、原子接口）
- wrangler.toml            Pages 部署配置（pages_build_output_dir = "public"，绑定 KV DB）
- christmas_friends_2026.html  单文件离线版归档（可直接在本地双击浏览器打开）

首次部署 / 轮换密钥步骤（在 d:\圣诞树 目录执行）：
1. 在 Cloudflare Pages 控制台或命令行设置两个 Secret（强烈建议轮换新 SECRET）：
   npx wrangler pages secret put INVITE_CODE --project-name christmas-friends-2026
   npx wrangler pages secret put SECRET --project-name christmas-friends-2026
2. 部署整站：
   npx wrangler pages deploy public --project-name christmas-friends-2026
