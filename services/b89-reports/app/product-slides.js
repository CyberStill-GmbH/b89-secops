(() => {
  const slides = Array.from(document.querySelectorAll('main > section'));
  function activate(focus) {
    const slide = slides.find((item) => '#' + item.id === location.hash) || slides[0];
    slides.forEach((item) => item.classList.toggle('active', item === slide));
    document.body.dataset.active = slide.id;
    if (focus) slide.focus();
  }
  window.addEventListener('hashchange', () => activate(true));
  document.addEventListener('keydown', (event) => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const index = slides.findIndex((item) => item.classList.contains('active'));
    const targets = { ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: slides.length - 1 };
    if (!Object.hasOwn(targets, event.key)) return;
    event.preventDefault();
    const target = slides[targets[event.key]];
    if (target) location.hash = target.id;
  });
  activate(false);
})();
