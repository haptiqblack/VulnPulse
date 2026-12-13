import { useEffect, useRef } from 'preact/hooks';

export function FluidBackground({ enabled = true, darkMode = false }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;

    const prefersReduced =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    if (!enabled || prefersReduced) {
      const ctx = canvas.getContext('2d');
      ctx?.clearRect(0, 0, canvas.width, canvas.height);
      return undefined;
    }

    const ctx = canvas.getContext('2d', { alpha: true });
    if (!ctx) return undefined;

    let rafId = 0;
    let width = 0;
    let height = 0;
    let dpr = 1;
    let pointerX = -9999;
    let pointerY = -9999;

    function resize() {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    function onPointerMove(e) {
      pointerX = e.clientX;
      pointerY = e.clientY;
    }

    function onPointerLeave() {
      pointerX = -9999;
      pointerY = -9999;
    }

    resize();
    window.addEventListener('resize', resize);
    window.addEventListener('mousemove', onPointerMove, { passive: true });
    window.addEventListener('mouseleave', onPointerLeave);

    const spacing = 30;
    const FRAME_INTERVAL = 1000 / 30;
    const startTime = performance.now();
    let lastFrame = 0;

    function draw(now) {
      if (document.hidden) {
        rafId = window.requestAnimationFrame(draw);
        return;
      }
      if (lastFrame && now - lastFrame < FRAME_INTERVAL) {
        rafId = window.requestAnimationFrame(draw);
        return;
      }
      lastFrame = now;

      const t = (now - startTime) * 0.0011;
      ctx.clearRect(0, 0, width, height);

      const cols = Math.ceil(width / spacing) + 2;
      const rows = Math.ceil(height / spacing) + 2;

      const baseRgb = darkMode ? '148, 175, 225' : '55, 85, 130';
      const accentRgb = darkMode ? '56, 152, 255' : '0, 113, 227';

      for (let r = 0; r < rows; r += 1) {
        const baseY = (r - 0.5) * spacing;
        for (let c = 0; c < cols; c += 1) {
          const baseX = (c - 0.5) * spacing;
          const wave = Math.sin(t + c * 0.34 + r * 0.24) + Math.cos(t * 0.8 + c * 0.18 - r * 0.32);
          let x = baseX + Math.sin(t * 0.9 + r * 0.28 + c * 0.19) * 3.8;
          let y = baseY + wave * 3.4;

          let boost = (wave + 2) * 0.25; // 0..1 wave crest intensity
          let accentMix = 0;

          if (pointerX > -1000) {
            const dx = x - pointerX;
            const dy = y - pointerY;
            const distSq = dx * dx + dy * dy;
            if (distSq < 22500) {
              const dist = Math.sqrt(distSq) || 1;
              const influence = 1 - dist / 150;
              x += (dx / dist) * influence * 7.5;
              y += (dy / dist) * influence * 7.5;
              accentMix = influence;
            }
          }

          const radius = 1.2 + boost * 0.65 + accentMix * 1.05;
          const alpha = darkMode
            ? 0.12 + boost * 0.16 + accentMix * 0.42
            : 0.10 + boost * 0.14 + accentMix * 0.36;

          const useAccent = accentMix > 0.22 || boost > 0.72;
          ctx.fillStyle = useAccent ? `rgba(${accentRgb}, ${alpha.toFixed(3)})` : `rgba(${baseRgb}, ${alpha.toFixed(3)})`;
          ctx.beginPath();
          ctx.arc(x, y, radius, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      rafId = window.requestAnimationFrame(draw);
    }

    rafId = window.requestAnimationFrame(draw);

    return () => {
      window.cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
      window.removeEventListener('mousemove', onPointerMove);
      window.removeEventListener('mouseleave', onPointerLeave);
    };
  }, [enabled, darkMode]);

  if (!enabled) return null;

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      class="fixed inset-0 pointer-events-none z-0"
    />
  );
}
