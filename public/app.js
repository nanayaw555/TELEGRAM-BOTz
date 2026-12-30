
let config = {};
let selectedBook = null;
let books = [];

const esc = value =>
  String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);

const currency = amount =>
  `${esc(config.currency || "GHS")} ${Number(amount).toFixed(2)}`;

async function api(url, options = {}) {
  const response = await fetch(url, {
    credentials: "same-origin",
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

// Load the website configuration and notebook collection.
async function load() {
  const [settings, collection] = await Promise.all([
    api("/api/config"),
    api("/api/books")
  ]);

  config = settings;
  books = Array.isArray(collection) ? collection : [];

  document.querySelector("#year").textContent =
    new Date().getFullYear();

  document.querySelector("#count").textContent =
    `${books.length} notebook${books.length === 1 ? "" : "s"}`;

  renderBooks();
}

// Display all published notebooks.
function renderBooks() {
  const container = document.querySelector("#books");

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
    const price = Number(book.price);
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
          data-id="${Number(book.id)}"
        >
          Request this book ↗
        </button>
      `
      : `
        <a
          class="cta full"
          href="/download/free/${Number(book.id)}"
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

// Open a paid notebook request.
function buy(id) {
  const book = books.find(item => Number(item.id) === Number(id));

  if (!book) {
    alert("This notebook could not be found.");
    return;
  }

  selectedBook = Number(book.id);

  document.querySelector("#modalTitle").textContent = book.title;

  document.querySelector("#modalPrice").textContent =
    `Price: ${currency(book.price)}`;

  document.querySelector("#modal").classList.remove("hidden");

  document.querySelector("#buyerName").focus();
}

// Close the purchase modal.
function closeModal() {
  document.querySelector("#modal").classList.add("hidden");
  selectedBook = null;
}

// Handle book buttons using event delegation.
document.querySelector("#books").addEventListener("click", event => {
  const button = event.target.closest('[data-action="buy"]');

  if (!button) return;

  buy(button.dataset.id);
});

// Close modal when clicking outside the modal card.
document.querySelector("#modal").addEventListener("click", event => {
  if (event.target.id === "modal") {
    closeModal();
  }
});

// Close modal using the Escape key.
document.addEventListener("keydown", event => {
  if (event.key === "Escape") {
    closeModal();
  }
});

// Submit paid notebook purchase request.
document.querySelector("#buyForm").addEventListener("submit", async event => {
  event.preventDefault();

  if (!selectedBook) {
    alert("Please select a notebook first.");
    return;
  }

  const form = event.target;
  const button = form.querySelector('button[type="submit"]');

  const originalText = button.textContent;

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

    closeModal();
    form.reset();

    // Notify the admin through WhatsApp if configured.
    const number = String(config.whatsapp || "").replace(/\D/g, "");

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
    button.disabled = false;
    button.textContent = originalText;
  }
});

// Initial page loading.
document.querySelector("#books").innerHTML = `
  <div class="empty">❄ Loading ICEMAN BOOK HUB library...</div>
`;

load().catch(error => {
  console.error("Library loading error:", error);

  document.querySelector("#count").textContent = "Library unavailable";

  document.querySelector("#books").innerHTML = `
    <div class="empty">
      Could not load the library.
      Please refresh the page or try again later.
    </div>
  `;
});
