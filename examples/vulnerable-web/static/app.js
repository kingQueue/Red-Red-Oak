// DELIBERATELY UNSAFE demo for `redredoak ai-audit`. Never run or copy this code.
export async function showComment(id) {
  const res = await fetch(`/comments/${id}`);
  const data = await res.json();
  document.getElementById("comment").innerHTML = data.comment; // WEB011 (A05): XSS
  try { localStorage.setItem("seen", id); } catch (e) {}          // WEB016 (A10): swallowed
}
