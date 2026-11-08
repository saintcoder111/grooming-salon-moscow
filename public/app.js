'use strict';
const $ = (s) => document.querySelector(s);
const STATUS = { new: 'ждёт подтверждения', confirmed: 'подтверждена', cancelled: 'отменена' };
const msg = (t) => { $('#msg').textContent = t || ''; };

async function api(method, url, body) {
  const r = await fetch(url, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || 'Ошибка');
  return data;
}

// Текст вставляем через textContent, чтобы чужой ввод не выполнился как код
function item(text, label, onClick) {
  const li = document.createElement('li');
  li.textContent = text;
  if (onClick) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'textbtn';
    b.textContent = label;
    b.addEventListener('click', async () => { try { await onClick(); await refresh(); } catch (e) { msg(e.message); } });
    li.append(b);
  }
  return li;
}

async function loadServices() {
  const list = await api('GET', '/api/services');
  $('#svcSel').replaceChildren(...list.map((s) => new Option(s, s)));
}

async function refresh() {
  try {
    const me = await api('GET', '/api/me');
    $('#guest').hidden = true;
    $('#user').hidden = false;
    $('#uName').textContent = me.name;
    const pets = await api('GET', '/api/pets');
    $('#pets').replaceChildren(...pets.map((p) => item(
      `${p.name}, ${p.kind === 'dog' ? 'собака' : 'кошка'}${p.breed ? ', ' + p.breed : ''}`,
      'удалить', () => api('DELETE', '/api/pets/' + p.id))));
    $('#petSel').replaceChildren(...pets.map((p) => new Option(p.name, p.id)));
    const ap = await api('GET', '/api/appointments');
    $('#appts').replaceChildren(...ap.map((a) => item(
      `${new Date(a.starts_at).toLocaleString('ru-RU')}, ${a.service}, ${a.pet}: ${STATUS[a.status] || a.status}`,
      'отменить', a.status === 'cancelled' ? null : () => api('DELETE', '/api/appointments/' + a.id))));
  } catch (e) {
    $('#guest').hidden = false;
    $('#user').hidden = true;
  }
}

function bind(sel, fn) {
  $(sel).addEventListener('submit', async (e) => {
    e.preventDefault();
    msg();
    try {
      await fn(Object.fromEntries(new FormData(e.target)));
      e.target.reset();
      await refresh();
    } catch (er) { msg(er.message); }
  });
}

bind('#regForm', (d) => api('POST', '/api/register', { ...d, consent: d.consent === 'on' }));
bind('#loginForm', (d) => api('POST', '/api/login', d));
bind('#petForm', (d) => api('POST', '/api/pets', d));
bind('#apptForm', (d) => api('POST', '/api/appointments', { ...d, pet_id: Number(d.pet_id), starts_at: new Date(d.starts_at).toISOString() }));
$('#logout').addEventListener('click', async () => { await api('POST', '/api/logout', {}); await refresh(); });
$('#delAcc').addEventListener('click', async () => {
  if (!window.confirm('Удалить аккаунт и все данные без возможности восстановления?')) return;
  try { await api('DELETE', '/api/me'); await refresh(); } catch (e) { msg(e.message); }
});

loadServices();
refresh();
