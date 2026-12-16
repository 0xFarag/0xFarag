// Print a review copy in place. Do not read evidence or submit a form.
(() => {
  'use strict';
  const button = document.querySelector('#al-print');
  const review = document.querySelector('#security-review');
  if (!review || !button) return;
  const rows = [...review.querySelectorAll('details')];
  let state;
  function restore() {
    if (!state) return;
    rows.forEach((row, i) => { row.open = state[i]; });
    state = null;
    document.body.classList.remove('al-printing');
  }
  window.addEventListener('afterprint', restore);
  button.hidden = false;
  button.addEventListener('click', () => {
    state = rows.map(row => row.open);
    rows.forEach(row => { row.open = true; });
    document.body.classList.add('al-printing');
    try { window.print(); } catch (error) { restore(); throw error; }
  });
})();
