// EIDOLON live viewer — a local web view that presents the guest's screen inside an
// iPhone frame and refreshes it continuously, so a booted iOS guest looks like a live
// device on the Mac. It serves whichever frame file the VMM is currently writing
// (ios_cg.png = genuine iOS CoreGraphics output; vmfb.png = boot/status framebuffer),
// picking the freshest so the demo shows real pixels the moment they flow.
//
// Click on the screen -> POST /touch {x,y} (normalized 0..1). The VMM's HID-injection
// endpoint (wired separately) turns that into a guest touch. Everything is local; no
// pixels leave the machine.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	dir      = flag.String("dir", ".", "directory the VMM writes frame PNGs into")
	frames   = flag.String("frames", "ios_cg.png,live.png,vmfb.png", "candidate frame files, best-first")
	addr     = flag.String("addr", "127.0.0.1:8888", "listen address (localhost only)")
	touchURL = flag.String("touch", "", "optional VMM touch-inject URL to forward clicks to (e.g. http://127.0.0.1:8899/touch)")
	fps      = flag.Int("fps", 15, "client refresh rate")
)

var httpClient = &http.Client{Timeout: 2 * time.Second}

// freshestFrame returns the best candidate frame path. Candidates are tried in list order
// (ios_cg.png = real iOS render first); an earlier one wins as long as it's reasonably fresh
// (<8s old), so the genuine render is preferred over the always-updating status screen and we
// only fall back when the render has actually stopped.
func freshestFrame() string {
	var newest string
	var newestT time.Time
	for _, name := range splitCSV(*frames) {
		p := filepath.Join(*dir, name)
		fi, err := os.Stat(p)
		if err != nil || fi.Size() == 0 {
			continue
		}
		if time.Since(fi.ModTime()) < 8*time.Second {
			return p // first (highest-priority) sufficiently-fresh frame wins
		}
		if newest == "" || fi.ModTime().After(newestT) {
			newest, newestT = p, fi.ModTime()
		}
	}
	return newest
}

func splitCSV(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ',' {
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

var mu sync.Mutex

func main() {
	flag.Parse()

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, indexHTML, *fps)
	})

	http.HandleFunc("/frame.png", func(w http.ResponseWriter, r *http.Request) {
		p := freshestFrame()
		if p == "" {
			http.Error(w, "no frame yet", http.StatusServiceUnavailable)
			return
		}
		mu.Lock()
		data, err := os.ReadFile(p)
		mu.Unlock()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "no-store, must-revalidate")
		w.Write(data)
	})

	http.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		p := freshestFrame()
		st := map[string]any{"frame": p, "ok": p != ""}
		if p != "" {
			if fi, err := os.Stat(p); err == nil {
				st["age_ms"] = time.Since(fi.ModTime()).Milliseconds()
				st["bytes"] = fi.Size()
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(st)
	})

	// Forward a normalized touch to the VMM's HID endpoint, if configured.
	http.HandleFunc("/touch", func(w http.ResponseWriter, r *http.Request) {
		if *touchURL == "" {
			w.WriteHeader(http.StatusOK)
			return
		}
		body, _ := json.Marshal(map[string]any{"kind": r.URL.Query().Get("kind")})
		_ = body
		req, _ := http.NewRequest("POST", *touchURL+"?"+r.URL.RawQuery, nil)
		resp, err := httpClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		resp.Body.Close()
		w.WriteHeader(http.StatusOK)
	})

	log.Printf("EIDOLON viewer on http://%s  (frames from %s: %s)", *addr, *dir, *frames)
	log.Fatal(http.ListenAndServe(*addr, nil))
}

const indexHTML = `<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>EIDOLON — iPhone8,4 · iOS 15.8.8</title>
<style>
 :root{color-scheme:dark}
 html,body{margin:0;height:100%%;background:#0b0d10;color:#e6e8ec;
   font:14px -apple-system,BlinkMacSystemFont,"SF Pro Text",system-ui,sans-serif}
 .wrap{min-height:100%%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:18px;padding:28px 16px}
 .phone{position:relative;width:320px;aspect-ratio:640/1136;border-radius:44px;
   background:#111;padding:14px;box-shadow:0 0 0 2px #2a2d33,0 24px 70px rgba(0,0,0,.6);}
 .phone::before{content:"";position:absolute;top:20px;left:50%%;transform:translateX(-50%%);
   width:120px;height:22px;background:#111;border-radius:0 0 16px 16px;z-index:3}
 .screen{position:relative;width:100%%;height:100%%;border-radius:32px;overflow:hidden;background:#000;cursor:crosshair}
 .screen img{width:100%%;height:100%%;object-fit:cover;display:block}
 .hud{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;color:#8b93a1;letter-spacing:.02em}
 .dot{display:inline-block;width:8px;height:8px;border-radius:50%%;background:#5c6;margin-right:6px;vertical-align:middle}
 .stale .dot{background:#c65}
 h1{font:600 16px system-ui;margin:0 0 2px}
 .sub{color:#8b93a1;font-size:12px}
</style></head><body>
<div class=wrap>
 <div style=text-align:center>
   <h1>iPhone8,4 · iOS 15.8.8</h1>
   <div class=sub>booted in EIDOLON · Hypervisor.framework · live guest screen</div>
 </div>
 <div class=phone><div class=screen id=screen>
   <img id=fb alt="guest screen" />
 </div></div>
 <div class=hud id=hud><span class=dot></span><span id=stat>connecting…</span></div>
</div>
<script>
const FPS=%d, img=document.getElementById('fb'), stat=document.getElementById('stat'), hud=document.getElementById('hud');
let ok=0;
function tick(){
  const u='/frame.png?t='+Date.now();
  const n=new Image();
  n.onload=()=>{ img.src=n.src; ok=Date.now(); };
  n.src=u;
}
setInterval(tick, Math.round(1000/FPS));
setInterval(async()=>{
  try{ const s=await (await fetch('/status')).json();
    if(s.ok){ stat.textContent='live · '+(s.age_ms||0)+'ms · '+((s.frame||'').split('/').pop());
      hud.classList.toggle('stale',(s.age_ms||0)>2000); }
    else stat.textContent='waiting for first frame…';
  }catch(e){ stat.textContent='viewer offline'; }
},500);
// click -> normalized touch
document.getElementById('screen').addEventListener('click',e=>{
  const r=e.currentTarget.getBoundingClientRect();
  const x=((e.clientX-r.left)/r.width).toFixed(4), y=((e.clientY-r.top)/r.height).toFixed(4);
  fetch('/touch?kind=tap&x='+x+'&y='+y,{method:'POST'}).catch(()=>{});
});
tick();
</script></body></html>`
