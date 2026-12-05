-- Private bucket for hub firmware images. Images contain the hub's secrets (Wi-Fi, device key), so the
-- bucket is never public: the `telinha` edge function hands each hub a short-lived signed URL with its offer.
-- An offer is set per hub: update telinha_hubs set ota_ver, ota_url = 'storage:telinha-firmware/<file>', ota_sha256, ota_size.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('telinha-firmware', 'telinha-firmware', false, 8388608, null)
on conflict (id) do nothing;
