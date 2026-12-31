
let config = {};
let selectedBook = null;
let books = [];
let heartbeatTimer = null;
let heartbeatBusy = false;
let purchaseBusy = false;

const $ = selector => document.querySelector(selector);

const esc = value =>
  String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);

const currency = amount =>
  `${esc(config.currency || "GHS")} ${Number(amount || 0).toFixed(2)}`;

async function api(url, options = {}) {
  const response = await fetch(url, {
    credentials: "same-origin",
    cache: "no-store",
    ...options
  });

  let data;

  try {
    data = await response.json();
  } catch {
    throw new Error("The server returned an unexpected response.");
  }

  if (!response.ok) {
    throw new Error(data.error || "Something went wrong.");
  }

  return data;
}

// VISITOR ACTIVITY TRACKING

async function sendHeartbeat() {
  if (heartbeatBusy || document.visibilityState === "hidden") {
    return;
  }

  heartbeatBusy = true;

  try {
    await api("/api/visitor/heartbeat", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: "{}"
    });
  } catch (error) {
    console.warn("Visitor heartbeat unavailable.");
  } finally {
    heartbeatBusy = false;
  }
}

function startHeartbeat() {
  if (heartbeatTimer) return;

  sendHeartbeat();

  heartbeatTimer = setInterval(sendHeartbeat, 30000);

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      sendHeartbeat();
    }
  });

  window.addEventListener("pageshow", sendHeartbeat);
}

// LOAD WEBSITE DATA

async function load() {
  const [settings, collection] = await Promise.all([
    api("/api/config"),
    api("/api/books")
  ]);

  config = settings || {};
  books = Array.isArray(collection) ? collection : [];

  if ($("#year")) {
    $("#year").textContent = new Date().getFullYear();
  }

  if ($("#count")) {
    $("#count").textContent =
      `${books.length} notebook${books.length === 1 ? "" : "s"}`;
  }

  renderBooks();
}

// DISPLAY PUBLISHED NOTEBOOKS

function renderBooks() {
  const container = $("#books");

  if (!container) return;

  if (!books.length) {
    container.innerHTML = `
      <div class="empty">
        ❄ No notebooks have been published yet.
        Check back soon for new books!
      </div>
    `;
    return;
  }

  container.innerHTML = books.map(book => {
    const id = Number(book.id);
    const price = Number(book.price) || 0;
    const hasCover = Boolean(book.cover);

    const cover = hasCover
      ? `
        <img
          src="/uploads/images/${encodeURIComponent(book.cover)}"
          alt="Cover of ${esc(book.title)}"
          loading="lazy"
          onerror="this.remove();this.parentElement.classList.add('no-cover')"
        >
      `
      : `<div class="book-placeholder">❄</div>`;

    const action = price > 0
      ? `
        <button
          class="cta full"
          type="button"
          data-action="buy"
          data-id="${id}"
        >
          Request this book ↗
        </button>
      `
      : `
        <a
          class="cta full"
          href="/download/free/${id}"
        >
          Download free ↓
        </a>
      `;

    return `
      <article class="book">
        <div class="cover ${hasCover ? "" : "no-cover"}">
          ${cover}
        </div>

        <div class="book-body">
          <h3>${esc(book.title)}</h3>

          <p>${esc(book.description)}</p>

          <div class="price">
            ${price > 0 ? currency(price) : "FREE"}
          </div>

          ${action}
        </div>
      </article>
    `;
  }).join("");
}

// OPEN PAID NOTEBOOK REQUEST

function buy(id) {
  const book = books.find(
    item => Number(item.id) === Number(id)
  );

  if (!book) {
    alert("This notebook could not be found.");
    return;
  }

  const modal = $("#modal");
  const title = $("#modalTitle");
  const price = $("#modalPrice");
  const name = $("#buyerName");

  if (!modal || !title || !price || !name) {
    alert("The purchase window could not be opened.");
    return;
  }

  selectedBook = Number(book.id);

  title.textContent = book.title;
  price.textContent = `Price: ${currency(book.price)}`;

  modal.classList.remove("hidden");

  name.focus();
}

// CLOSE PURCHASE MODAL

function closeModal() {
  const modal = $("#modal");

  if (modal) {
    modal.classList.add("hidden");
  }

  selectedBook = null;
  purchaseBusy = false;
}

window.closeModal = closeModal;

// BOOK BUTTON EVENT HANDLING

const booksContainer = $("#books");

if (booksContainer) {
  booksContainer.addEventListener("click", event => {
    const button = event.target.closest('[data-action="buy"]');

    if (!button) return;

    buy(button.dataset.id);
  });
}

// CLOSE MODAL WHEN CLICKING OUTSIDE

const modal = $("#modal");

if (modal) {
  modal.addEventListener("click", event => {
    if (event.target.id === "modal") {
      closeModal();
    }
  });
}

// ESCAPE KEY

document.addEventListener("keydown", event => {
  if (event.key === "Escape") {
    closeModal();
  }
});

// SUBMIT PAID PURCHASE REQUEST

const buyForm = $("#buyForm");

if (buyForm) {
  buyForm.addEventListener("submit", async event => {
    event.preventDefault();

    if (purchaseBusy) return;

    if (!selectedBook) {
      alert("Please select a notebook first.");
      return;
    }

    const form = event.target;
    const button = form.querySelector('button[type="submit"]');

    if (!button) return;

    const originalText = button.textContent;

    purchaseBusy = true;
    button.disabled = true;
    button.textContent = "Sending request...";

    try {
      const data = Object.fromEntries(new FormData(form));

      const result = await api("/api/requests", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          name: data.name,
          phone: data.phone,
          bookId: selectedBook
        })
      });

      const requestedBook = books.find(
        book => Number(book.id) === selectedBook
      );

      const bookTitle = requestedBook?.title || "your notebook";

      const number = String(config.whatsapp || "")
        .replace(/\D/g, "");

      closeModal();
      form.reset();

      if (number) {
        const message =
          `Hello, I submitted a purchase request for ${bookTitle}. ` +
          `My request number is ${result.requestId}.`;

        window.open(
          `https://wa.me/${number}?text=${encodeURIComponent(message)}`,
          "_blank",
          "noopener,noreferrer"
        );
      }

      alert(
        `${result.message} Request #${result.requestId}`
      );

    } catch (error) {
      alert(error.message || "Could not submit your request.");
    } finally {
      purchaseBusy = false;
      button.disabled = false;
      button.textContent = originalText;
    }
  });
}

// INITIAL PAGE LOADING

if ($("#books")) {
  $("#books").innerHTML = `
    <div class="empty">
      ❄ Loading ICEMAN BOOK HUB library...
    </div>
  `;
}

startHeartbeat();

load().catch(error => {
  console.error("Library loading error:", error);

  if ($("#count")) {
    $("#count").textContent = "Library unavailable";
  }

  if ($("#books")) {
    $("#books").innerHTML = `
      <div class="empty">
        Could not load the library.
        Please refresh the page or try again later.
      </div>
    `;
  }
});
