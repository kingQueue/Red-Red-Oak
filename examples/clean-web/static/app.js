// Safe counterpart of examples/vulnerable-web/static/app.js.
export async function showComment(id) {
  const res = await fetch(`/comments/${encodeURIComponent(id)}`);
  const data = await res.json();
  document.getElementById("comment").textContent = data.comment;
}
