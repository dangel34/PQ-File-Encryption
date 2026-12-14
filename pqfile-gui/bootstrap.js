// Page bootstrap for the pqfile web app, loaded as a plain external script so
// the Content-Security-Policy can forbid inline scripts ('unsafe-inline').
// Runs synchronously from <head>, before the WASM module starts.
(function () {
  // Favicon: draw icon.png onto a rounded, tinted 32x32 tile.
  var img = new Image();
  img.onload = function () {
    var c = document.createElement('canvas');
    c.width = 32; c.height = 32;
    var x = c.getContext('2d');
    x.fillStyle = '#89b4fa';
    x.beginPath();
    x.roundRect(0, 0, 32, 32, 6);
    x.fill();
    x.drawImage(img, 2, 2, 28, 28);
    var l = document.createElement('link');
    l.rel = 'icon'; l.href = c.toDataURL();
    document.head.appendChild(l);
  };
  img.src = 'icon.png';

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js');
  }
})();

// Called from Rust via wasm_bindgen after the first egui frame is rendered,
// so it must stay a global function.
function hide_loader() {
  var loader = document.getElementById('loader');
  if (loader) loader.classList.add('hidden');
}
