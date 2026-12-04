// Filters the posts list in the browser using the URL, e.g. /posts#filter=security
// insecure: the value from the URL is written into the page with innerHTML *DOM-based XSS*
// /posts#filter=<img src=x onerror=alert(document.cookie)>  runs the attacker's script
// (the part after # is never sent to the server, so the server can't see or block it)

function applyFilter() {
  const match = location.hash.match(/filter=(.*)/);
  const term = match ? decodeURIComponent(match[1]) : '';

  document.getElementById('filter-info').innerHTML = term ? 'Showing posts matching: <b>' + term + '</b>' : '';

  document.querySelectorAll('.post').forEach(post => {
    const matches = post.textContent.toLowerCase().includes(term.toLowerCase());
    post.style.display = matches ? '' : 'none';
  });
}

document.getElementById('filter').addEventListener('input', event => {
  location.hash = 'filter=' + encodeURIComponent(event.target.value);
});

window.addEventListener('hashchange', applyFilter);
applyFilter();