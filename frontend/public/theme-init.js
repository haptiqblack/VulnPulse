(function () {
  try {
    if (localStorage.getItem('vulnpulse-theme') === 'dark') {
      document.documentElement.classList.add('dark');
    }
  } catch (e) {}
})();
