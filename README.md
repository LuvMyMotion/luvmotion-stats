# luvmotion-stats

Private stats for the LuvMyMotion link page. `collect.mjs` runs every 6 hours on GitHub Actions. It reads public follower counts for TikTok, YouTube, Twitch and Discord, plus link clicks from GoatCounter. It then saves everything **encrypted** in `data.enc`. The dashboard (`index.html`, served by GitHub Pages) only shows numbers after you enter the passphrase.

Repository secrets:
- `STATS_PASSPHRASE`: the passphrase that unlocks the dashboard. If you change it, delete `data.enc` first; the old history can't be opened with a new passphrase.
- `GOATCOUNTER_TOKEN`: a GoatCounter API token with read access.
