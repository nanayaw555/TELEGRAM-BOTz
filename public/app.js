"use strict";

let config = {};
let selectedBook = null;
let books = [];
let heartbeatTimer = null;
let heartbeatBusy = false;
let purchaseBusy = false;
let previousFocus = null;

const $ = selector => document.querySelector(selector);

const esc = value =>
  String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);

const currency = amount => {
  const value = Number(amount || 0);

  return `${esc(config.currency || "GHS")} ${
    Number.isFinite(value) ? value.toFixed(2) : "0.00"
  }`;
};

function notify(message) {
  alert(String(message || "Something went wrong."));
}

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

// KALI-STYLE STATUS DISPLAY

function setStatus(message, type = "info") {
  const status = $("#systemStatus");

  if (!status) return;

  status.textContent = String(message);
  status.dataset.status = type;
}

// VISITOR ACTIVITY TRACKING

async function sendHeartbeat() {
  if (
    heartbeatBusy ||
    document.visibilityState === "hidden"
  ) {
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
  } catch {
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
  setStatus("Connecting to library...", "loading");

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

  setStatus("Library connection established.", "online");
}

// DISPLAY PUBLISHED NOTEBOOKS

function renderBooks() {
  const container = $("#books");

  if (!container) return;

  if (!books.length) {
    container.innerHTML = `
      <div class="empty">
        <span aria-hidden="true">▣</span>
        <p>No notebooks have been published yet.</p>
        <p>Check back soon for new books!</p>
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
          data-book-cover
        >
      `
      : `
        <div class="book-placeholder" aria-hidden="true">
          ▣
        </div>
      `;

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

// HANDLE BROKEN BOOK COVER IMAGES

const booksContainer = $("#books");

if (booksContainer) {
  booksContainer.addEventListener("error", event => {
    const image = event.target;

    if (
      image instanceof HTMLImageElement &&
      image.matches("[data-book-cover]")
    ) {
      const cover = image.closest(".cover");

      image.remove();

      if (cover) {
        cover.classList.add("no-cover");
        cover.innerHTML = `
          <div class="book-placeholder" aria-hidden="true">
            ▣
          </div>
        `;
      }
    }
  }, true);
}

// OPEN PAID NOTEBOOK REQUEST

function buy(id) {
  const book = books.find(
    item => Number(item.id) === Number(id)
  );

  if (!book) {
    notify("This notebook could not be found.");
    return;
  }

  const modal = $("#modal");
  const title = $("#modalTitle");
  const price = $("#modalPrice");
  const name = $("#buyerName");

  if (!modal || !title || !price || !name) {
    notify("The purchase window could not be opened.");
    return;
  }

  previousFocus = document.activeElement;
  selectedBook = Number(book.id);

  title.textContent = book.title;
  price.textContent = `Price: ${currency(book.price)}`;

  modal.classList.remove("hidden");
  modal.setAttribute("aria-hidden", "false");

  name.focus();
}

// CLOSE PURCHASE MODAL

function closeModal() {
  const modal = $("#modal");

  if (modal) {
    modal.classList.add("hidden");
    modal.setAttribute("aria-hidden", "true");
  }

  selectedBook = null;
  purchaseBusy = false;

  if (
    previousFocus &&
    typeof previousFocus.focus === "function"
  ) {
    previousFocus.focus();
  }

  previousFocus = null;
}

window.closeModal = closeModal;

// BOOK BUTTON EVENT HANDLING

if (booksContainer) {
  booksContainer.addEventListener("click", event => {
    const button = event.target.closest('[data-action="buy"]');

    if (!button || !booksContainer.contains(button)) {
      return;
    }

    buy(button.dataset.id);
  });
}

// CLOSE MODAL WHEN CLICKING OUTSIDE

const modal = $("#modal");

if (modal) {
  modal.addEventListener("click", event => {
    if (event.target === modal) {
      closeModal();
    }
  });
}

// ESCAPE KEY

document.addEventListener("keydown", event => {
  if (event.key === "Escape") {
    const activeModal = $("#modal");

    if (
      activeModal &&
      !activeModal.classList.contains("hidden")
    ) {
      closeModal();
    }
  }
});

// SUBMIT PAID PURCHASE REQUEST

const buyForm = $("#buyForm");

if (buyForm) {
  buyForm.addEventListener("submit", async event => {
    event.preventDefault();

    if (purchaseBusy) return;

    if (!selectedBook) {
      notify("Please select a notebook first.");
      return;
    }

    const form = event.currentTarget;
    const button = form.querySelector('button[type="submit"]');

    if (!button) return;

    const originalText = button.textContent;

    purchaseBusy = true;
    button.disabled = true;
    button.textContent = "Sending request...";

    try {
      const formData = new FormData(form);

      const name = String(formData.get("name") || "").trim();
      const phone = String(formData.get("phone") || "").trim();

      if (!name || !phone) {
        throw new Error("Please enter your name and phone number.");
      }

      const result = await api("/api/requests", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          name,
          phone,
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

      notify(
        `${result.message} Request #${result.requestId}`
      );

    } catch (error) {
      notify(
        error.message || "Could not submit your request."
      );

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
      <span aria-hidden="true">▣</span>
      <p>Connecting to ICEMAN BOOK HUB...</p>
      <p>Loading library resources...</p>
    </div>
  `;
}

startHeartbeat();

load().catch(error => {
  console.error("Library loading error:", error);

  setStatus("Library connection unavailable.", "error");

  if ($("#count")) {
    $("#count").textContent = "Library unavailable";
  }

  if ($("#books")) {
    $("#books").innerHTML = `
      <div class="empty">
        <p>Library connection failed.</p>
        <p>Please refresh the page or try again later.</p>
      </div>
    `;
  }
});

// CLEAN UP HEARTBEAT TIMER

window.addEventListener("pagehide", () => {
  if (heartbeatTimer) {
    clearInterval(heartbeatTimer);
    heartbeatTimer = null;
  }
});
