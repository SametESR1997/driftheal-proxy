try {
  const theme = localStorage.getItem('driftheal-theme') === 'light' ? 'light' : 'dark';
  document.documentElement.dataset.theme = theme;
  if (theme === 'light') {
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', '#eef5fa');
  }
} catch {}
