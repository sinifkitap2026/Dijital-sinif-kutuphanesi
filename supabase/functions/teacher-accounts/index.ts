import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const APP_ORIGIN = "https://sinifkitap-test.onrender.com";
const corsHeaders = {
  "Access-Control-Allow-Origin": APP_ORIGIN,
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};
function reply(body: Record<string, unknown>, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}
async function sha256(value: string) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest)).map(x => x.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return reply({ error: "Yalnızca POST desteklenir." }, 405);
  if (req.headers.get("origin") !== APP_ORIGIN) return reply({ error: "Bu ortamdan işlem yapılamaz." }, 403);

  try {
    const url = Deno.env.get("SUPABASE_URL");
    const publishableKey = Deno.env.get("SUPABASE_ANON_KEY");
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !publishableKey || !serviceRoleKey) return reply({ error: "Sunucu kimlik doğrulama ayarları eksik." }, 500);

    const adminClient = createClient(url, serviceRoleKey, { auth: { persistSession: false, autoRefreshToken: false } });
    const body = await req.json();
    const action = String(body?.action ?? "");

    // Username login: the email address is never returned to the browser.
    if (action === "username_login") {
      const username = String(body?.username ?? "").trim().toLowerCase();
      const password = String(body?.password ?? "");
      if (!/^[a-z0-9][a-z0-9._-]{2,23}$/.test(username) || !password || password.length > 256) {
        return reply({ error: "Kullanıcı adı veya şifre hatalı." }, 401);
      }
      const ip = (req.headers.get("cf-connecting-ip") || req.headers.get("x-real-ip") || req.headers.get("x-forwarded-for") || "unknown").split(",")[0].trim();
      const bucket = await sha256(ip + "|" + username);
      const { data: attemptCount, error: throttleError } = await adminClient.rpc("consume_login_attempt", { p_bucket_key: bucket });
      if (throttleError) return reply({ error: "Giriş güvenlik kontrolü şu anda kullanılamıyor." }, 503);
      if (Number(attemptCount) > 5) return reply({ error: "Çok fazla başarısız deneme yapıldı. 15 dakika sonra tekrar deneyin." }, 429);

      const { data: profile } = await adminClient.from("profiles").select("id").eq("username", username).maybeSingle();
      if (!profile) return reply({ error: "Kullanıcı adı veya şifre hatalı." }, 401);
      const { data: authData, error: authLookupError } = await adminClient.auth.admin.getUserById(profile.id);
      const email = authLookupError ? null : authData.user?.email;
      if (!email) return reply({ error: "Kullanıcı adı veya şifre hatalı." }, 401);

      const authResponse = await fetch(url + "/auth/v1/token?grant_type=password", {
        method: "POST",
        headers: { apikey: publishableKey, "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      if (!authResponse.ok) return reply({ error: "Kullanıcı adı veya şifre hatalı." }, 401);
      const session = await authResponse.json();
      await adminClient.rpc("clear_login_attempt", { p_bucket_key: bucket });
      return reply({ ok: true, session: { access_token: session.access_token, refresh_token: session.refresh_token } });
    }

    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.replace(/^Bearer\s+/i, "");
    if (!token || token === authHeader) return reply({ error: "Oturum doğrulanamadı." }, 401);
    const userClient = createClient(url, publishableKey, {
      auth: { persistSession: false, autoRefreshToken: false },
      global: { headers: { Authorization: `Bearer ${token}` } },
    });
    const { data: userData, error: userError } = await userClient.auth.getUser(token);
    if (userError || !userData.user) return reply({ error: "Oturum geçersiz veya süresi dolmuş." }, 401);
    const { data: callerProfile, error: callerError } = await userClient
      .from("profiles").select("id, role").eq("id", userData.user.id).single();
    if (callerError || !callerProfile) return reply({ error: "Kullanıcı profili doğrulanamadı." }, 403);

    if (action === "set_teacher_credentials") {
      if (callerProfile.role !== "admin") return reply({ error: "Bu işlem yalnızca yöneticilere açıktır." }, 403);
      const profileId = String(body?.profile_id ?? "").trim();
      const username = String(body?.username ?? "").trim().toLowerCase();
      const temporaryPassword = String(body?.temporary_password ?? "");
      if (!/^[a-z0-9][a-z0-9._-]{2,23}$/.test(username)) return reply({ error: "Kullanıcı adı 3-24 karakter olmalıdır." }, 400);
      if (temporaryPassword.length < 12 || temporaryPassword.length > 128) return reply({ error: "Geçici şifre en az 12 karakter olmalıdır." }, 400);
      const { data: target, error: targetError } = await adminClient.from("profiles").select("id, role, full_name, class_id, username").eq("id", profileId).single();
      if (targetError || !target || target.role !== "teacher") return reply({ error: "Öğretmen profili bulunamadı." }, 404);
      const { data: targetClass } = await adminClient.from("classes").select("name").eq("id", target.class_id).maybeSingle();
      if (targetClass?.name !== "3/A" || target.full_name !== "Nurdan Altınok") return reply({ error: "Bu işlem yalnızca doğrulanmış 3/A öğretmen profili için kullanılabilir." }, 403);
      const { data: updatedProfile, error: profileUpdateError } = await adminClient.from("profiles").update({ username }).eq("id", profileId).select("id, username").single();
      if (profileUpdateError) {
        if (profileUpdateError.code === "23505") return reply({ error: "Bu kullanıcı adı başka bir hesap tarafından kullanılıyor." }, 409);
        return reply({ error: "Kullanıcı adı kaydedilemedi." }, 500);
      }
      const { error: passwordError } = await adminClient.auth.admin.updateUserById(profileId, { password: temporaryPassword });
      if (passwordError) {
        if (!target.username) await adminClient.from("profiles").update({ username: null }).eq("id", profileId);
        else await adminClient.from("profiles").update({ username: target.username }).eq("id", profileId);
        return reply({ error: "Geçici şifre ayarlanamadı; kullanıcı adı önceki durumuna döndürüldü." }, 500);
      }
      return reply({ ok: true, full_name: target.full_name, username: updatedProfile.username, class_name: targetClass.name, message: "Mevcut öğretmen hesabına kullanıcı adı ve geçici şifre tanımlandı." });
    }
    if (action === "create_test_teacher") {
      if (callerProfile.role !== "admin") return reply({ error: "Bu işlem yalnızca yöneticilere açıktır." }, 403);
      const email = "nurdan.altinok@atlas-test.invalid";
      const fullName = "Nurdan Altınok";
      const { data: cls, error: classError } = await adminClient.from("classes").select("id, name").eq("name", "3/A").single();
      if (classError || !cls) return reply({ error: "3/A sınıfı bulunamadı." }, 404);
      const { data: existingUsers, error: listError } = await adminClient.auth.admin.listUsers({ page: 1, perPage: 1000 });
      if (listError) return reply({ error: "Test hesabı kontrol edilemedi." }, 500);
      const existing = existingUsers.users.find((u: { email?: string }) => (u.email || "").toLowerCase() === email);
      if (existing) return reply({ error: "Bu test e-posta adresi zaten kayıtlı. İkinci hesap oluşturulmadı." }, 409);
      const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#";
      const bytes = new Uint8Array(20);
      crypto.getRandomValues(bytes);
      const temporaryPassword = Array.from(bytes, b => alphabet[b % alphabet.length]).join("");
      const { data: created, error: createError } = await adminClient.auth.admin.createUser({
        email, password: temporaryPassword, email_confirm: true,
        user_metadata: { full_name: fullName, test_account: true }
      });
      if (createError || !created.user) return reply({ error: createError?.message || "Test hesabı oluşturulamadı." }, 400);
      const { error: profileError } = await adminClient.from("profiles").insert({
        id: created.user.id, full_name: fullName, role: "teacher", class_id: cls.id, username: null
      });
      if (profileError) {
        await adminClient.auth.admin.deleteUser(created.user.id);
        return reply({ error: "Test profili oluşturulamadı; kullanıcı geri alındı. " + profileError.message }, 500);
      }
      return reply({ ok: true, email, temporary_password: temporaryPassword, username_to_set: "nurdanaltinok", class_name: "3/A", message: "E-posta gönderilmeden test öğretmen hesabı oluşturuldu." });
    }

    if (action === "create_class") {
      if (callerProfile.role !== "admin") return reply({ error: "Bu işlem yalnızca yöneticilere açıktır." }, 403);
      const name = String(body?.name ?? "").trim().toUpperCase();
      if (!/^([1-4])[/]([A-Z])$/.test(name)) return reply({ error: "Sınıf adı 1/A ile 4/Z arasında, örneğin 4/D biçiminde olmalıdır." }, 400);
      const { data: created, error: createError } = await adminClient.from("classes")
        .insert({ name, teacher_name: null, is_active: true }).select("id,name,teacher_name,is_active").single();
      if (createError) {
        if (createError.code === "23505") return reply({ error: "Bu sınıf ve şube zaten kayıtlı." }, 409);
        return reply({ error: "Sınıf oluşturulamadı." }, 500);
      }
      return reply({ ok: true, class: created, message: name + " sınıfı oluşturuldu." });
    }

    if (action === "set_class_active") {
      if (callerProfile.role !== "admin") return reply({ error: "Bu işlem yalnızca yöneticilere açıktır." }, 403);
      const classId = Number(body?.class_id);
      const isActive = body?.is_active;
      if (!Number.isSafeInteger(classId) || classId <= 0 || typeof isActive !== "boolean") return reply({ error: "Sınıf ve durum bilgisi geçersiz." }, 400);
      const { data: updated, error: updateError } = await adminClient.from("classes")
        .update({ is_active: isActive }).eq("id", classId).select("id,name,is_active").single();
      if (updateError || !updated) return reply({ error: "Sınıf durumu güncellenemedi." }, 500);
      return reply({ ok: true, class: updated, message: updated.name + (isActive ? " yeniden etkinleştirildi." : " pasifleştirildi. Geçmiş kayıtlar korunur.") });
    }

    if (action === "create_teacher") {
      if (callerProfile.role !== "admin") return reply({ error: "Bu işlem yalnızca yöneticilere açıktır." }, 403);
      const fullName = String(body?.full_name ?? "").trim();
      const username = String(body?.username ?? "").trim().toLowerCase();
      const classId = Number(body?.class_id);
      let temporaryPassword = String(body?.temporary_password ?? "");
      if (fullName.length < 3 || fullName.length > 120) return reply({ error: "Öğretmen adı 3-120 karakter olmalıdır." }, 400);
      if (!/^[a-z0-9][a-z0-9._-]{2,23}$/.test(username)) return reply({ error: "Kullanıcı adı 3-24 karakter olmalıdır." }, 400);
      if (!Number.isSafeInteger(classId) || classId <= 0) return reply({ error: "Geçerli bir sınıf seçin." }, 400);
      if (temporaryPassword && (temporaryPassword.length < 12 || temporaryPassword.length > 128)) return reply({ error: "Geçici şifre en az 12 karakter olmalıdır." }, 400);
      const { data: cls, error: classError } = await adminClient.from("classes").select("id,name,is_active").eq("id", classId).single();
      if (classError || !cls || cls.is_active === false) return reply({ error: "Seçilen sınıf bulunamadı veya pasif durumda." }, 400);
      const { data: occupied } = await adminClient.from("profiles").select("id").eq("class_id", classId).eq("role", "teacher").limit(1).maybeSingle();
      if (occupied) return reply({ error: "Bu sınıfa zaten bir öğretmen hesabı atanmış." }, 409);
      const { data: owner } = await adminClient.from("profiles").select("id").eq("username", username).limit(1).maybeSingle();
      const { data: pending } = await adminClient.from("profiles").select("id").eq("pending_username", username).limit(1).maybeSingle();
      if (owner || pending) return reply({ error: "Bu kullanıcı adı başka bir hesap tarafından kullanılıyor." }, 409);
      if (!temporaryPassword) {
        const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
        const bytes = new Uint8Array(24);
        crypto.getRandomValues(bytes);
        temporaryPassword = Array.from(bytes, b => alphabet[b % alphabet.length]).join("");
      }
      // Supabase Auth requires an email/phone identity. This reserved, non-deliverable
      // address is internal only; teachers sign in with their username through this function.
      const internalEmail = username + "@sinifkitap.invalid";
      const { data: created, error: createError } = await adminClient.auth.admin.createUser({
        email: internalEmail, password: temporaryPassword, email_confirm: true,
        app_metadata: { must_change_password: true, account_type: "teacher" },
        user_metadata: { full_name: fullName }
      });
      if (createError || !created.user) return reply({ error: createError?.message || "Öğretmen hesabı oluşturulamadı." }, 400);
      const { error: profileError } = await adminClient.from("profiles").insert({
        id: created.user.id, full_name: fullName, role: "teacher", class_id: classId, username, pending_username: null
      });
      if (profileError) {
        await adminClient.auth.admin.deleteUser(created.user.id);
        if (profileError.code === "23505") return reply({ error: "Kullanıcı adı zaten kullanılıyor." }, 409);
        return reply({ error: "Öğretmen profili oluşturulamadı; hesap geri alındı." }, 500);
      }
      const { error: classUpdateError } = await adminClient.from("classes").update({ teacher_name: fullName }).eq("id", classId);
      if (classUpdateError) {
        await adminClient.from("profiles").delete().eq("id", created.user.id);
        await adminClient.auth.admin.deleteUser(created.user.id);
        return reply({ error: "Öğretmen sınıfa atanamadı; hesap geri alındı." }, 500);
      }
      return reply({ ok: true, full_name: fullName, username, class_name: cls.name, temporary_password: temporaryPassword,
        message: "Öğretmen hesabı oluşturuldu. İlk girişte geçici şifresini değiştirmelidir." });
    }

    if (action === "reset_teacher_password") {
      if (callerProfile.role !== "admin") return reply({ error: "Bu işlem yalnızca yöneticilere açıktır." }, 403);
      const profileId = String(body?.profile_id ?? "").trim();
      const { data: target, error: targetError } = await adminClient.from("profiles").select("id,role,full_name,username").eq("id", profileId).single();
      if (targetError || !target || target.role !== "teacher") return reply({ error: "Öğretmen hesabı bulunamadı." }, 404);
      const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
      const bytes = new Uint8Array(24);
      crypto.getRandomValues(bytes);
      const temporaryPassword = Array.from(bytes, b => alphabet[b % alphabet.length]).join("");
      const { data: authTarget, error: authTargetError } = await adminClient.auth.admin.getUserById(profileId);
      if (authTargetError || !authTarget.user) return reply({ error: "Öğretmen kimliği doğrulanamadı." }, 404);
      const { error: passwordError } = await adminClient.auth.admin.updateUserById(profileId, {
        password: temporaryPassword,
        app_metadata: { ...(authTarget.user.app_metadata || {}), must_change_password: true }
      });
      if (passwordError) return reply({ error: "Yeni geçici şifre atanamadı." }, 500);
      return reply({ ok: true, full_name: target.full_name, username: target.username, temporary_password: temporaryPassword,
        message: "Yeni geçici şifre oluşturuldu. Öğretmen ilk girişte şifresini değiştirmelidir." });
    }

    if (action === "complete_password_change") {
      if (callerProfile.role !== "teacher") return reply({ error: "Bu işlem yalnızca öğretmen hesaplarına açıktır." }, 403);
      const { data: authTarget, error: authTargetError } = await adminClient.auth.admin.getUserById(userData.user.id);
      if (authTargetError || !authTarget.user) return reply({ error: "Hesap doğrulanamadı." }, 404);
      const { error: updateError } = await adminClient.auth.admin.updateUserById(userData.user.id, {
        app_metadata: { ...(authTarget.user.app_metadata || {}), must_change_password: false }
      });
      if (updateError) return reply({ error: "İlk giriş güvenlik durumu güncellenemedi." }, 500);
      return reply({ ok: true });
    }

    if (action === "invite_teacher") {
      if (callerProfile.role !== "admin") return reply({ error: "Bu işlem yalnızca yöneticilere açıktır." }, 403);
      const email = String(body?.email ?? "").trim().toLowerCase();
      const fullName = String(body?.full_name ?? "").trim();
      const username = String(body?.username ?? "").trim().toLowerCase();
      const classId = Number(body?.class_id);
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return reply({ error: "Geçerli bir e-posta adresi girin." }, 400);
      if (fullName.length < 3 || fullName.length > 120) return reply({ error: "Öğretmen adı 3-120 karakter olmalıdır." }, 400);
      if (!/^[a-z0-9][a-z0-9._-]{2,23}$/.test(username)) return reply({ error: "Kullanıcı adı 3-24 karakter olmalıdır." }, 400);
      if (!Number.isSafeInteger(classId) || classId <= 0) return reply({ error: "Geçerli bir sınıf seçin." }, 400);
      const { data: cls, error: classError } = await adminClient.from("classes").select("id,name,is_active").eq("id", classId).single();
      if (classError || !cls || cls.is_active === false) return reply({ error: "Seçilen sınıf bulunamadı veya pasif durumda." }, 400);
      const { data: existingTeacher } = await adminClient.from("profiles").select("id").eq("class_id", classId).eq("role", "teacher").limit(1).maybeSingle();
      if (existingTeacher) return reply({ error: "Bu sınıfa zaten bir öğretmen hesabı atanmış. Önce mevcut öğretmenin sınıf atamasını yönetin." }, 409);
      const { data: usernameOwner } = await adminClient.from("profiles").select("id").eq("username", username).limit(1).maybeSingle();
      const { data: pendingOwner } = await adminClient.from("profiles").select("id").eq("pending_username", username).limit(1).maybeSingle();
      if (usernameOwner || pendingOwner) return reply({ error: "Bu kullanıcı adı başka bir hesap tarafından kullanılıyor veya ayrılmış." }, 409);
      const { data: invited, error: inviteError } = await adminClient.auth.admin.inviteUserByEmail(email, { redirectTo: APP_ORIGIN });
      if (inviteError || !invited.user) return reply({ error: inviteError?.message ?? "Davet oluşturulamadı." }, 400);
      const { error: profileError } = await adminClient.from("profiles").insert({
        id: invited.user.id, full_name: fullName, role: "teacher", class_id: classId, username: null, pending_username: username,
      });
      if (profileError) {
        await adminClient.auth.admin.deleteUser(invited.user.id);
        if (profileError.code === "23505") return reply({ error: "Bu kullanıcı adı başka bir hesap tarafından kullanılıyor." }, 409);
        return reply({ error: "Öğretmen profili oluşturulamadı; davet geri alındı." }, 500);
      }
      const { error: classUpdateError } = await adminClient.from("classes").update({ teacher_name: fullName }).eq("id", classId);
      if (classUpdateError) {
        await adminClient.from("profiles").delete().eq("id", invited.user.id);
        await adminClient.auth.admin.deleteUser(invited.user.id);
        return reply({ error: "Öğretmen sınıfa atanamadı; davet geri alındı." }, 500);
      }
      return reply({ ok: true, message: "Davet e-postası gönderildi. Öğretmen bağlantıdan hesabını etkinleştirip belirlediğiniz kullanıcı adıyla kendi şifresini oluşturabilir.", username });
    }

    if (action === "set_username") {
      const username = String(body?.username ?? "").trim().toLowerCase();
      if (!/^[a-z0-9][a-z0-9._-]{2,23}$/.test(username)) return reply({ error: "Kullanıcı adı 3-24 karakter olmalı; İngilizce harf, rakam, nokta, tire ve alt çizgi kullanılabilir." }, 400);
      const { data: current, error: currentError } = await adminClient.from("profiles").select("id, role, username, pending_username").eq("id", userData.user.id).single();
      if (currentError || !current || !["admin", "teacher"].includes(current.role)) return reply({ error: "Hesap profili bulunamadı." }, 403);
      if (current.username) return reply({ error: "Kullanıcı adı daha önce belirlenmiş. Değişiklik için yöneticinizle görüşün." }, 409);
      if (current.pending_username && current.pending_username !== username) return reply({ error: "Yönetici tarafından belirlenen kullanıcı adını kullanın: " + current.pending_username }, 409);
      const { data: updated, error: updateError } = await adminClient.from("profiles").update({ username, pending_username: null }).eq("id", userData.user.id).is("username", null).select("id, username").maybeSingle();
      if (updateError) {
        if (updateError.code === "23505") return reply({ error: "Bu kullanıcı adı başka bir hesap tarafından kullanılıyor." }, 409);
        return reply({ error: "Kullanıcı adı kaydedilemedi." }, 500);
      }
      if (!updated) return reply({ error: "Kullanıcı adı kaydedilemedi. Sayfayı yenileyip tekrar deneyin." }, 409);
      return reply({ ok: true, username: updated.username });
    }

    return reply({ error: "Geçersiz işlem." }, 400);
  } catch (error) {
    return reply({ error: "İşlem tamamlanamadı.", detail: error instanceof Error ? error.message : String(error) }, 500);
  }
});