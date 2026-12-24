'use strict';

// Подтверждение необратимых действий
document.querySelectorAll('form[data-confirm]').forEach((form) => {
  form.addEventListener('submit', (event) => {
    if (!window.confirm(form.dataset.confirm)) event.preventDefault();
  });
});

document.querySelectorAll('[data-print]').forEach((button) => {
  button.addEventListener('click', () => window.print());
});

document.querySelectorAll('[data-copy]').forEach((button) => {
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
      button.textContent = 'Скопировано';
    } catch {
      button.textContent = 'Не вышло: выделите и скопируйте вручную';
    }
  });
});

// Открытый адрес сам исчезает с экрана
document.querySelectorAll('[data-autohide]').forEach((block) => {
  const counter = block.querySelector('[data-countdown]');
  const deadline = Date.now() + Number(block.dataset.autohide) * 1000;
  const timer = setInterval(() => {
    const left = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
    counter.textContent = left;
    if (left === 0) {
      clearInterval(timer);
      const note = document.createElement('p');
      note.textContent = 'Адрес снова скрыт.';
      block.replaceWith(note);
    }
  }, 500);
});

// Предварительная цена. Окончательную сервер считает сам при создании заявки.
const form = document.querySelector('form[data-estimate]');
if (form) {
  const out = form.querySelector('[data-estimate-out]');
  const rub = (value) => `${value.toLocaleString('ru-RU')} ₽`;
  let request;
  let delay;

  const say = (text) => {
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = text;
    out.replaceChildren(p);
  };

  const line = (name, price, cls) => {
    const li = document.createElement('li');
    if (cls) li.className = cls;
    [name, price].forEach((text) => {
      const span = document.createElement('span');
      span.textContent = text;
      li.append(span);
    });
    return li;
  };

  const update = async () => {
    // На сервер уходят только эти поля, адрес в расчёте не участвует
    const data = new FormData();
    form.querySelectorAll('[name=pests]:checked').forEach((box) => data.append('pests', box.value));
    if (!data.has('pests')) return say('Выберите вредителей, и здесь появится цена.');
    ['object_type', 'area', 'slot'].forEach((name) => data.append(name, form.elements[name].value));
    request?.abort();
    request = new AbortController();
    try {
      const response = await fetch(form.dataset.estimate, {
        method: 'POST', body: data, signal: request.signal,
        headers: { 'X-CSRFToken': document.querySelector('meta[name=csrf-token]').content },
      });
      const result = await response.json();
      if (!response.ok) return say(result.error);
      const list = document.createElement('ul');
      list.className = 'estimate';
      result.lines.forEach((l) => list.append(
        line(l.warranty ? `${l.name}, гарантия ${l.warranty} мес.` : `${l.name}, без гарантии`, rub(l.price))));
      list.append(line('Итого', rub(result.total), 'total'));
      out.replaceChildren(list);
    } catch (error) {
      if (error.name !== 'AbortError') say('Не удалось рассчитать цену. Заявку всё равно можно отправить.');
    }
  };

  form.addEventListener('input', (event) => {
    if (['pests', 'object_type', 'area', 'slot'].includes(event.target.name)) {
      clearTimeout(delay);
      delay = setTimeout(update, 250);
    }
  });
  update();
}
