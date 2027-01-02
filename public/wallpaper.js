// Animated wallpapers drawn live at the screen's own resolution (no large video files).
(() => {
  "use strict";
  const canvas = document.createElement("canvas");
  canvas.id = "live-wallpaper";
  canvas.setAttribute("aria-hidden", "true");
  document.body.prepend(canvas);
  const ctx = canvas.getContext("2d");
  const names = ["Cyber 8K", "Terminal", "Radar", "Matrix", "Stars", "Snow", "Network", "Off"];
  let mode = "Cyber 8K", w, h, items = [], last = 0;
  try { mode = localStorage.getItem("wallpaper") || (matchMedia("(prefers-reduced-motion: reduce)").matches ? "Off" : mode); } catch {}
  if (!names.includes(mode)) mode = "Cyber 8K";
  const lines = ["> iceman --secure-boot", "[ OK ] firewall watch", "[ OK ] library online", "0x4F 0x9A 0xC3 0x1E", "> monitor --live", "[ .. ] scanning own logs", "access: protected", "> status: ACTIVE"];
  const rand = n => Math.random() * n;

  function reset() {
    // The picture sits behind the animation. Phones get a lighter portrait version to save memory.
    const picture = innerHeight > innerWidth ? "/wallpaper-phone.jpg" : "/wallpaper-8k.jpg";
    canvas.style.background = mode === "Cyber 8K" ? `url(${picture}) center / cover` : "";
    canvas.style.opacity = mode === "Cyber 8K" ? ".4" : "1"; // keeps page text readable
    const ratio = Math.min(devicePixelRatio || 1, 2);
    w = innerWidth; h = innerHeight;
    canvas.width = w * ratio; canvas.height = h * ratio;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    const count = mode === "Matrix" ? Math.ceil(w / 18) : mode === "Network" ? Math.min(70, w / 14) : Math.min(180, w / 5);
    items = Array.from({ length: count }, (_, i) => ({
      x: mode === "Matrix" ? i * 18 : rand(w), y: rand(h),
      vx: rand(.6) - .3, vy: rand(.6) - .3, r: rand(2) + .5
    }));
  }

  function draw(time) {
    requestAnimationFrame(draw);
    if (mode === "Off" || time - last < 40) return; // about 25 fps, easier on phone batteries
    last = time;
    if (mode === "Cyber 8K") {
      ctx.clearRect(0, 0, w, h);
      ctx.fillStyle = "rgba(120,255,210,.9)";
      for (const p of items) {
        p.y += p.r * 1.5; if (p.y > h) { p.y = 0; p.x = rand(w); }
        ctx.fillRect(p.x, p.y, 1.5, p.r * 7);
      }
      const y = (time / 12) % h;
      ctx.fillStyle = "rgba(80,220,255,.12)"; ctx.fillRect(0, y, w, 60);
      return;
    }
    if (mode === "Terminal") {
      ctx.clearRect(0, 0, w, h);
      ctx.fillStyle = "rgba(54,255,155,.35)"; ctx.font = "12px monospace";
      const step = Math.floor(time / 450);
      for (let y = 20, i = 0; y < h; y += 18, i++) {
        ctx.fillText(lines[(i + step) % lines.length], 8, y);
        if (w > 600) ctx.fillText(lines[(i * 3 + step) % lines.length], w - 200, y);
      }
      return;
    }
    if (mode === "Radar") {
      const x = w / 2, y = h / 2, r = Math.min(w, h) * .46, a = time / 900;
      ctx.clearRect(0, 0, w, h);
      ctx.strokeStyle = "rgba(54,255,155,.3)"; ctx.lineWidth = 1;
      for (let i = 1; i <= 4; i++) { ctx.beginPath(); ctx.arc(x, y, r * i / 4, 0, Math.PI * 2); ctx.stroke(); }
      for (let i = 0; i < 24; i++) {
        ctx.strokeStyle = `rgba(54,255,155,${.5 * (1 - i / 24)})`;
        ctx.beginPath(); ctx.moveTo(x, y);
        ctx.lineTo(x + r * Math.cos(a - i * .03), y + r * Math.sin(a - i * .03)); ctx.stroke();
      }
      return;
    }
    if (mode === "Matrix") {
      // fade old characters towards transparent
      ctx.globalCompositeOperation = "destination-out";
      ctx.fillStyle = "rgba(0,0,0,.09)"; ctx.fillRect(0, 0, w, h);
      ctx.globalCompositeOperation = "source-over";
      ctx.fillStyle = "rgba(54,255,155,.55)"; ctx.font = "15px monospace";
      for (const p of items) {
        ctx.fillText(Math.random() > .5 ? "1" : "0", p.x, p.y);
        p.y = p.y > h + rand(400) ? 0 : p.y + 18;
      }
      return;
    }
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = "rgba(190,235,255,.75)";
    for (const p of items) {
      if (mode === "Stars") { p.x += (p.x - w / 2) * .004 * p.r; p.y += (p.y - h / 2) * .004 * p.r; }
      else if (mode === "Snow") { p.x += p.vx; p.y += p.r * .7; }
      else { p.x += p.vx; p.y += p.vy; }
      if (p.x < 0 || p.x > w || p.y < 0 || p.y > h) {
        p.x = rand(w); p.y = mode === "Snow" ? 0 : rand(h);
      }
      ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2); ctx.fill();
    }
    if (mode !== "Network") return;
    for (let i = 0; i < items.length; i++) for (let j = i + 1; j < items.length; j++) {
      const d = Math.hypot(items[i].x - items[j].x, items[i].y - items[j].y);
      if (d > 120) continue;
      ctx.strokeStyle = `rgba(80,190,255,${.4 * (1 - d / 120)})`;
      ctx.beginPath(); ctx.moveTo(items[i].x, items[i].y); ctx.lineTo(items[j].x, items[j].y); ctx.stroke();
    }
  }

  const bar = document.createElement("div");
  bar.id = "wallpaper-bar";
  const toggle = document.createElement("button");
  toggle.type = "button"; toggle.textContent = "🎨"; toggle.setAttribute("aria-label", "Choose wallpaper");
  const menu = document.createElement("div");
  menu.hidden = true;
  const buttons = names.map(name => {
    const b = document.createElement("button");
    b.type = "button"; b.textContent = name;
    b.onclick = () => {
      mode = name; menu.hidden = true;
      try { localStorage.setItem("wallpaper", name); } catch {}
      mark(); reset(); ctx.clearRect(0, 0, w, h);
    };
    menu.append(b);
    return b;
  });
  const mark = () => buttons.forEach(b => b.setAttribute("aria-pressed", b.textContent === mode));
  toggle.onclick = () => { menu.hidden = !menu.hidden; };
  bar.append(menu, toggle);
  document.body.append(bar);

  addEventListener("resize", () => { if (innerWidth !== w) reset(); });
  mark(); reset(); requestAnimationFrame(draw);
})();
