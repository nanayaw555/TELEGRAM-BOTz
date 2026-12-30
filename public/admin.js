
const $ = selector => document.querySelector(selector);

const safe = value =>
  String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  }[char]));

const api = async (url, options = {}) => {
  const response = await fetch(url, {
    credentials: "same-origin",
    ...options
  });

  let data = {};
  try {
    data = await response.json();
  } catch {
    data = {};
  }

  if (!response.ok) {
    throw new Error(data.error || `Request failed (${response.status})`);
  }

  return data;
};

async function refresh() {
  const [requests, books] = await Promise.all([
    api("/api/admin/requests"),
    api("/api/books")
  ]);

  $("#requests").innerHTML = requests.length
    ? requests.map(item => `
      <div class="request">
        <div>
          <b>${safe(item.book_title)}</b>
          <p>${safe(item.buyer_name)} · ${safe(item.phone)} · ${safe(item.price)} GHS</p>
          <span class="status">${safe(item.status)}</span>
        </div>
        ${item.status === "pending" ? `
          <div class="actions">
            <button class="approve" onclick="approve(${Number(item.id)})">Already paid ✓</button>
            <button class="reject" onclick="rejectReq(${Number(item.id)})">Reject</button>
          </div>
        ` : ""}
      </div>
    `).join("")
    : '<p class="hint">No purchase requests yet.</p>';

  $("#adminBooks").innerHTML = books.length
    ? books.map(book => `
      <div class="admin-book">
        <div>
          <b>${safe(book.title)}</b>
          <p>${Number(book.price) > 0 ? safe(book.price) + " GHS" : "Free"} · ${safe(String(book.description || "").slice(0, 100))}</p>
        </div>
        <button class="reject" onclick="removeBook(${Number(book.id)})">Delete</button>
      </div>
    `).join("")
    : '<p class="hint">No published notebooks.</p>';
}

async function showDash() {
  $("#loginPanel").classList.add("hidden");
  $("#dashboard").classList.remove("hidden");

  try {
    await refresh();
  } catch (error) {
    alert("Dashboard loading error: " + error.message);
  }
}

async function approve(id) {
  try {
    const data = await api(`/api/admin/requests/${id}/approve`, {
      method: "POST"
    });

    alert("Request approved. If WhatsApp does not open automatically, use the returned link.");

    if (data.whatsappUrl) {
      location.href = data.whatsappUrl;
    }

    await refresh();
  } catch (error) {
    alert(error.message);
  }
}

async function rejectReq(id) {
  if (!confirm("Reject this purchase request?")) return;

  try {
    await api(`/api/admin/requests/${id}/reject`, {
      method: "POST"
    });
    await refresh();
  } catch (error) {
    alert(error.message);
  }
}

async function removeBook(id) {
  if (!confirm("Delete this notebook?")) return;

  try {
    await api(`/api/admin/books/${id}`, {
      method: "DELETE"
    });
    await refresh();
  } catch (error) {
    alert(error.message);
  }
}

$("#loginForm").addEventListener("submit", async event => {
  event.preventDefault();

  const button = event.target.querySelector('button[type="submit"], button');
  const oldText = button.textContent;

  button.disabled = true;
  button.textContent = "Checking...";

  try {
    await api("/api/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        pin: new FormData(event.target).get("pin")
      })
    });

    await showDash();
  } catch (error) {
    alert(error.message);
  } finally {
    button.disabled = false;
    button.textContent = oldText;
  }
});

$("#uploadForm").addEventListener("submit", async event => {
  event.preventDefault();

  const form = event.target;
  const button = form.querySelector("button");
  const message = $("#uploadMsg");
  const oldText = button.textContent;

  const bookFile = form.querySelector('[name="book"]').files[0];
  const coverFile = form.querySelector('[name="cover"]').files[0];
  const title = form.querySelector('[name="title"]').value.trim();
  const description = form.querySelector('[name="description"]').value.trim();
  const price = Number(form.querySelector('[name="price"]').value);

  message.textContent = "";

  if (!title || !description || !bookFile) {
    message.textContent = "Please enter the notebook details and select a PDF.";
    return;
  }

  if (bookFile.type !== "application/pdf" &&
      !bookFile.name.toLowerCase().endsWith(".pdf")) {
    message.textContent = "The notebook file must be a PDF.";
    return;
  }

  if (coverFile && !coverFile.type.startsWith("image/")) {
    message.textContent = "Please select a valid cover image.";
    return;
  }

  if (!Number.isFinite(price) || price < 0) {
    message.textContent = "Please enter a valid price.";
    return;
  }

  button.disabled = true;
  button.textContent = "Publishing...";
  message.textContent = "Uploading your notebook. Please wait...";

  try {
    await api("/api/admin/books", {
      method: "POST",
      body: new FormData(form)
    });

    message.textContent = "Notebook published successfully!";
    form.reset();

    try {
      await refresh();
    } catch (refreshError) {
      message.textContent =
        "Notebook uploaded, but the dashboard list could not refresh. Reload the page.";
    }
  } catch (error) {
    message.textContent = "Upload failed: " + error.message;
  } finally {
    button.disabled = false;
    button.textContent = oldText;
  }
});

$("#logout").addEventListener("click", async () => {
  try {
    await api("/api/admin/logout", { method: "POST" });
    location.reload();
  } catch (error) {
    alert(error.message);
  }
});

api("/api/admin/session")
  .then(data => {
    if (data.loggedIn) showDash();
  })
  .catch(error => {
    console.error("Session check failed:", error);
  });
