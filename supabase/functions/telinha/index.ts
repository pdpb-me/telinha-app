// telinha: the one HTTPS call a telinha hub makes every few minutes.
//
// Deployed with JWT verification off: a hub is not a logged-in user. It proves who it is with its own
// device key, which telinha_poll() checks against the SHA-256 hash in telinha_hubs. This function holds
// the project's secret key (from its environment, never in the repo) and is the only caller of telinha_poll().
//
// Request (POST, JSON):
//   { "key": "<hub device key>",
//     "have": 12,      // id of the message the hub holds now; omit if none
//     "seen": 12,      // id of a message cleared by a key press, not reported yet; omit if none
//     "fw": "hub 1.0", "rssi": -61, "up": 86400,                          // optional status
//     "tin": 21.4, "rin": 52, "tout": 9.8, "rout": 81, "co2": 870,       // optional readings, stored per poll
//     "heap": 180000, "heapmin": 150000, "heapblk": 90000, "psram": 7900000,
//     "boots": 12, "rst": "poweron", "stk": 2400,                         // optional health, stored per poll
//     "n1rx", "n1lost", "n2rx", "n2lost", "wdis", "pfail", "ffail", "rerr",    // counters since boot
//     "adv": "abrir", "advtxt": "ABRA", "advwhy": "...",                  // v1.1: advice as on the screen
//     "n1age": 40, "n1rssi": -70, "n2age": 200, "n2rssi": -82,           // v1.1: s since each node's last packet
//     "hubmv": 4010, "n1mv": 3900, "n2mv": 3850,                          // v1.1: battery mV, only if measured
//     "n1fw": 1010, "n2fw": 1010, "n1upd": 0, "n2upd": 0, "n1try": 1, "n2try": 1 }  // hub 1.11: node firmware code,
//                                                                         // last update result, attempts
//
// Response 200:
//   { "msg": 12 | null,           // message to show; null = show none
//     "kind": "pedro" | "lembrete", "at": "08:00",                       // header, local time of the hub
//     "bmp": "<base64>",           // only when msg != have: 696 x 200, 1 bpp, 87 B/row, MSB left, 1 = black
//     "plants": false,             // indoor plants due for watering
//     "next": 300,                 // seconds to the next poll
//     "ota": { "ver", "url", "sha256", "size" },                         // only when an update is offered
//     "ota1"/"ota2": { "code", "url", "sha256", "size" } }               // node image to relay, only while the
//                                                                         // node reports nXfw and it differs
// An offer stored as "storage:<bucket>/<path>" points at the private firmware bucket: the image holds the
// hub's secrets, so each poll gets a fresh signed URL valid for OTA_URL_S seconds, and no offer at all if
// the file is missing.
// 401 = wrong key. Anything else: { "error": "..." }, and the hub keeps what it shows.
import { createClient } from "npm:@supabase/supabase-js@2";

function secretKey(): string {
  const named = Deno.env.get("SUPABASE_SECRET_KEYS");
  if (named) {
    const key = JSON.parse(named)["default"];
    if (key) return key;
  }
  return Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
}

const db = createClient(Deno.env.get("SUPABASE_URL")!, secretKey(), { auth: { persistSession: false } });

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

const OTA_URL_S = 3600;
const NODE_URL_MAX = 768;   // the hub's buffer for a node image URL

const int = (v: unknown) => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null);

Deno.serve(async (req) => {
  if (req.method !== "POST") return json({ error: "POST only" }, 405);
  let body: Record<string, unknown>;
  try {
    body = await req.json();
  } catch {
    return json({ error: "body must be JSON" }, 400);
  }
  if (typeof body?.key !== "string" || body.key.length < 32) return json({ error: "key is required" }, 401);

  // Status and readings go to the database as text; it keeps only plain numbers
  const status: Record<string, string> = {};
  for (const k of ["fw", "rst", "rssi", "up", "tin", "rin", "tout", "rout", "co2", "heap", "heapmin", "heapblk", "psram", "boots", "stk",
                   "n1rx", "n1lost", "n2rx", "n2lost", "wdis", "pfail", "ffail", "rerr",
                   "n1age", "n2age", "n1rssi", "n2rssi", "hubmv", "n1mv", "n2mv",
                   "n1fw", "n2fw", "n1upd", "n2upd", "n1try", "n2try"]) {
    const v = body[k];
    if (typeof v === "number" && Number.isFinite(v)) status[k] = String(Math.round(v * 100) / 100);
    else if ((k === "fw" || k === "rst") && typeof v === "string") status[k] = v.slice(0, 40);
  }
  for (const [k, n] of [["adv", 16], ["advtxt", 40], ["advwhy", 100]] as const) {
    if (typeof body[k] === "string") status[k] = (body[k] as string).slice(0, n);
  }

  const { data, error } = await db.rpc("telinha_poll", {
    p_key: body.key,
    p_have: int(body.have),
    p_seen: int(body.seen),
    p_status: status,
  });
  if (error) {
    if (error.code === "28000") return json({ error: "invalid device credentials" }, 401);
    console.error("telinha_poll failed:", error.code, error.message);
    return json({ error: "database error" }, 500);
  }
  // Hub image (ota) and node images (ota1, ota2): sign the private file, or drop the offer
  for (const k of ["ota", "ota1", "ota2"]) {
    const offer = data?.[k] as { url?: string } | undefined;
    if (!offer?.url?.startsWith("storage:")) continue;
    const [bucket, ...rest] = offer.url.slice("storage:".length).split("/");
    const signed = await db.storage.from(bucket).createSignedUrl(rest.join("/"), OTA_URL_S);
    if (signed.error || !signed.data?.signedUrl) {
      console.error(`${k} sign failed:`, offer.url, signed.error?.message);
      delete data[k];
    } else if (k !== "ota" && signed.data.signedUrl.length >= NODE_URL_MAX) {
      console.error(`${k} url too long for the hub:`, signed.data.signedUrl.length);
      delete data[k];
    } else {
      offer.url = signed.data.signedUrl;
    }
  }
  return json(data);
});
