const el = document.getElementById('msg');
el.textContent = new URLSearchParams(location.search).get('q') || '';
fetch('/api/data').then(r => r.json()).then(d => { el.textContent = d.title; });
