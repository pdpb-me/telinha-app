# Telinha app

Phone web app (installable PWA, Portuguese UI) that sends messages, reminders, drawings and a plant-watering
reminder to the telinha, an 800x480 1-bit e-paper hub (XIAO ePaper EE05). The app draws each message as a
696x200 1-bit picture; the hub only fetches it and copies it to the panel.

| Path | What |
|---|---|
| `app/` | The web app, one HTML file plus manifest, service worker and icons. Published to GitHub Pages by `.github/workflows/pages.yml` on push to `main`. |
| `supabase/migrations/` | Tables and functions, all prefixed `telinha_`, in the Supabase project shared with home-sensing. |
| `supabase/functions/telinha/` | The hub's one HTTPS call (contract at the top of the file). |
| `supabase/functions/telinha-join/` | Turns a single-use invite link into an account (email + password). |
| `tools/make_icons.py` | Draws the app icons. |

## Security

- Posting needs a login, and only accounts in `telinha_members` can read or post (row level security).
  Accounts are made from invite links (96 random bits, 7 days, used once) created by an admin in the app.
  The app's own address carries no secret, so a shared link cannot post.
- Each hub has its own device key; only its SHA-256 hash is stored in `telinha_hubs.key_hash`. Keys live in
  the firmware's git-ignored `secrets.h`, never here.
- The Supabase key in `app/index.html` is the publishable key, public by design.
- No personal data in this repo: names and emails live in the database.

## Hub contract (summary)

`POST /functions/v1/telinha` with `{key, have, seen, fw, rssi, up, tin, rin, tout, rout, co2}` →
`{msg, kind, at, bmp, plants, next, ota}`. Bitmap: 696x200, 87 bytes per row, MSB = leftmost pixel,
1 = black, base64 (23,200 chars), sent only when `msg` differs from `have`. `msg: null` = show nothing.
Full text at the top of `supabase/functions/telinha/index.ts`.
