// telinha-join: turns a single-use invite into an account for the telinha app.
//
// Request (POST, JSON): { "code": "<invite code from the link>", "email": "...", "password": "..." }
// - New person: creates the account with that email and password (no confirmation email: the project's
//   mail service only writes to its own team) and makes them a member.
// - Invite made for an existing account (invite.email set): sets that account's password instead.
// Then the app logs in with email and password as usual.
// Deployed with JWT verification off; the invite code is the credential (96 random bits, 7 days, used once).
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

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...CORS, "Content-Type": "application/json" } });

async function sha256(text: string) {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
  if (req.method !== "POST") return json({ error: "POST only" }, 405);
  let body: Record<string, unknown>;
  try {
    body = await req.json();
  } catch {
    return json({ error: "body must be JSON" }, 400);
  }
  const code = typeof body.code === "string" ? body.code.trim().toLowerCase() : "";
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  const password = typeof body.password === "string" ? body.password : "";
  if (!/^[0-9a-f]{24}$/.test(code)) return json({ error: "convite inválido" }, 400);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ error: "e-mail inválido" }, 400);
  if (password.length < 8) return json({ error: "a senha precisa de pelo menos 8 caracteres" }, 400);

  // Claim the invite first, so two tries at once cannot both use it
  const { data: invite, error: claimError } = await db.from("telinha_invites")
    .update({ used_at: new Date().toISOString() })
    .eq("code_hash", await sha256(code)).is("used_at", null).gt("expires_at", new Date().toISOString())
    .select("code_hash, name, role, is_admin, email").maybeSingle();
  if (claimError) {
    console.error("claim failed:", claimError.message);
    return json({ error: "erro no servidor" }, 500);
  }
  if (!invite) return json({ error: "convite inválido, expirado ou já usado" }, 403);
  const release = () => db.from("telinha_invites").update({ used_at: null }).eq("code_hash", invite.code_hash);

  const { data: existing, error: findError } = await db.rpc("telinha_user_id_by_email", { p_email: email });
  if (findError) {
    await release();
    console.error("lookup failed:", findError.message);
    return json({ error: "erro no servidor" }, 500);
  }

  let userId: string;
  if (invite.email) {
    // Invite for an existing account: only that address, and it sets the password
    if (invite.email.toLowerCase() !== email || !existing) {
      await release();
      return json({ error: "este convite é para outro e-mail" }, 403);
    }
    const { error } = await db.auth.admin.updateUserById(existing, { password, email_confirm: true });
    if (error) {
      await release();
      return json({ error: "não deu para definir a senha: " + error.message }, 400);
    }
    userId = existing;
  } else {
    if (existing) {
      await release();
      return json({ error: "este e-mail já tem uma conta" }, 409);
    }
    const { data, error } = await db.auth.admin.createUser({ email, password, email_confirm: true });
    if (error || !data.user) {
      await release();
      return json({ error: "não deu para criar a conta: " + (error?.message ?? "") }, 400);
    }
    userId = data.user.id;
  }

  const { error: memberError } = await db.from("telinha_members")
    .upsert({ user_id: userId, name: invite.name, role: invite.role, is_admin: invite.is_admin });
  if (memberError) {
    console.error("member insert failed:", memberError.message);
    return json({ error: "erro no servidor" }, 500);
  }
  return json({ ok: true, name: invite.name });
});
