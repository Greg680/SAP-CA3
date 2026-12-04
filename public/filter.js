// Filters the posts list in the browser using the URL, for example: /posts#filter=security
// secure: the value from the URL is added using textContent this is done so so the browser treats it as text, never as HTML
function applyFilter() {
  const match = location.hash.match(/filter=(.*)/);
  const term = match ? decodeURIComponent(match[1]) : '';

  const info = document.getElementById('filter-info');
  info.textContent = '';
  if (term) {
    const bold = document.createElement('b');
    bold.textContent = term;
    info.append('Showing posts matching: ', bold);
  }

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