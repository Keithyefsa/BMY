(() => {
  "use strict";

  const API_BASE = "https://bmy-api.yefsatech.online";
  const TOKEN_KEY = "bmy_session_token";
  const USER_KEY = "bmy_session_user";
  const BUSINESSES_KEY = "bmy_session_businesses";
  const $ = (id) => document.getElementById(id);
  const views = ["loginView", "businessView", "dashboardView"];
  let sessionToken = sessionStorage.getItem(TOKEN_KEY) || "";
  let currentUser = null;
  let businesses = [];
  let currentBusiness = null;

  $("year").textContent = new Date().getFullYear();

  function showView(id) {
    views.forEach((view) => $(view).classList.toggle("hidden", view !== id));
    $("logoutBtn").classList.toggle("hidden", id === "loginView");
  }

  function setMessage(id, message, success = false) {
    const el = $(id);
    el.textContent = message || "";
    el.classList.toggle("success", Boolean(success));
  }

  async function api(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (options.body) headers["Content-Type"] = "application/json";
    if (sessionToken) headers.Authorization = `Bearer ${sessionToken}`;
    const response = await fetch(`${API_BASE}${path}`, { ...options, headers });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(payload.error || payload.message || `Request failed (${response.status})`);
      error.status = response.status;
      throw error;
    }
    return payload;
  }

  function saveSession(data) {
    sessionToken = data.token;
    currentUser = data.user;
    businesses = Array.isArray(data.businesses) ? data.businesses : [];
    sessionStorage.setItem(TOKEN_KEY, sessionToken);
    sessionStorage.setItem(USER_KEY, JSON.stringify(currentUser));
    sessionStorage.setItem(BUSINESSES_KEY, JSON.stringify(businesses));
  }

  function clearSession() {
    sessionToken = "";
    currentUser = null;
    businesses = [];
    currentBusiness = null;
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(USER_KEY);
    sessionStorage.removeItem(BUSINESSES_KEY);
  }

  function renderBusinesses() {
    const list = $("businessList");
    list.replaceChildren();
    if (!businesses.length) {
      setMessage("businessMessage", "Your account has no active business memberships. Contact your administrator.");
      return;
    }
    setMessage("businessMessage", "");
    businesses.forEach((business) => {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "business-card";
      const title = document.createElement("h3");
      title.textContent = business.business_name || `Business ${business.business_id}`;
      const detail = document.createElement("p");
      detail.textContent = `Business ID: ${business.business_id} · Plan: ${business.subscription_status || "—"}`;
      const role = document.createElement("span");
      role.className = "business-role";
      role.textContent = business.role || "member";
      button.append(title, detail, role);
      button.addEventListener("click", () => openBusiness(business));
      list.append(button);
    });
  }

  function formatMoney(value) {
    const currency = $("dashboardCurrency").dataset.currency || "UGX";
    return `${currency} ${Number(value || 0).toLocaleString(undefined, { maximumFractionDigits: 2 })}`;
  }

  function renderSalesTrend(items) {
    const chart = $("salesTrend");
    chart.replaceChildren();

    if (!Array.isArray(items) || items.length === 0) {
      const empty = document.createElement("p");
      empty.className = "empty-activity";
      empty.textContent = "No sales trend data is available yet.";
      chart.append(empty);
      return;
    }

    const values = items.map((item) => Math.max(0, Number(item.total || 0)));
    const maximum = Math.max(...values, 0);
    const hasSales = maximum > 0;

    items.forEach((item, index) => {
      const value = values[index];
      const column = document.createElement("div");
      column.className = "sales-chart-column";

      const amount = document.createElement("span");
      amount.className = "sales-chart-amount";
      amount.textContent = hasSales ? compactMoney(value) : "0";

      const track = document.createElement("div");
      track.className = "sales-chart-track";
      track.setAttribute("role", "img");
      track.setAttribute("aria-label", `${item.month || "Month"}: ${formatMoney(value)}`);

      const bar = document.createElement("div");
      bar.className = "sales-chart-bar";
      bar.style.height = hasSales ? `${Math.max(3, (value / maximum) * 100)}%` : "3px";
      bar.title = `${item.month || "Month"}: ${formatMoney(value)}`;
      track.append(bar);

      const label = document.createElement("span");
      label.className = "sales-chart-label";
      label.textContent = item.month || "—";

      column.append(amount, track, label);
      chart.append(column);
    });

    if (!hasSales) {
      const note = document.createElement("p");
      note.className = "sales-chart-note";
      note.textContent = "No sales recorded in the last six months.";
      chart.append(note);
    }
  }

  function compactMoney(value) {
    const currency = $("dashboardCurrency").dataset.currency || "UGX";
    return `${currency} ${Number(value || 0).toLocaleString(undefined, {
      notation: "compact",
      maximumFractionDigits: 1
    })}`;
  }

  function renderActivity(items) {
    const list = $("recentActivity");
    list.replaceChildren();
    if (!items || !items.length) {
      const empty = document.createElement("p");
      empty.className = "empty-activity";
      empty.textContent = "No business activity recorded yet.";
      list.append(empty);
      return;
    }
    items.forEach((item) => {
      const row = document.createElement("div");
      row.className = "activity-row";
      const details = document.createElement("div");
      const title = document.createElement("strong");
      title.textContent = item.description || item.type;
      const meta = document.createElement("span");
      const date = item.date ? new Date(item.date).toLocaleString() : "Date unavailable";
      meta.textContent = `${item.type} · ${date}`;
      details.append(title, meta);
      const amount = document.createElement("strong");
      amount.className = "activity-amount";
      amount.textContent = formatMoney(item.amount);
      row.append(details, amount);
      list.append(row);
    });
  }

  async function loadDashboard(businessId) {
    setMessage("dashboardMessage", "Loading your business figures…", true);
    try {
      const data = await api(`/api/business/${encodeURIComponent(businessId)}/dashboard`);
      $("dashboardCurrency").dataset.currency = data.currency || "UGX";
      $("salesTotal").textContent = formatMoney(data.sales?.total);
      $("salesCount").textContent = `${Number(data.sales?.count || 0).toLocaleString()} sales recorded`;
      $("productCount").textContent = Number(data.inventory?.product_count || 0).toLocaleString();
      $("lowStockCount").textContent = `${Number(data.inventory?.low_stock_count || 0).toLocaleString()} low-stock items`;
      $("purchaseTotal").textContent = formatMoney(data.purchases?.total);
      $("supplierBalance").textContent = `${formatMoney(data.purchases?.supplier_balance)} outstanding`;
      $("expenseTotal").textContent = formatMoney(data.expenses?.total);
      $("expenseCount").textContent = `${Number(data.expenses?.count || 0).toLocaleString()} expenses recorded`;
      $("customerCount").textContent = Number(data.customer_count || 0).toLocaleString();
      renderSalesTrend(data.sales_trend);
      renderActivity(data.recent_activity);
      setMessage("dashboardMessage", "Dashboard updated from your business records.", true);
    } catch (error) {
      setMessage("dashboardMessage", error.message || "Unable to load dashboard data.");
      if (error.status === 401) await signOut(true);
    }
  }

  function stockCell(text, className = "") {
    const cell = document.createElement("td");
    cell.textContent = text;
    if (className) cell.className = className;
    return cell;
  }

  async function loadStock() {
    if (!currentBusiness) return;
    setMessage("stockMessage", "Loading stock records…", true);
    try {
      const data = await api(`/api/business/${encodeURIComponent(currentBusiness.business_id)}/stock`);
      const productSelect = $("stockProduct");
      const selected = productSelect.value;
      productSelect.replaceChildren();
      const prompt = document.createElement("option");
      prompt.value = "";
      prompt.textContent = data.products.length ? "Choose a product" : "No products registered";
      productSelect.append(prompt);

      const productsBody = $("stockProducts");
      productsBody.replaceChildren();
      if (!data.products.length) {
        const emptyRow = document.createElement("tr");
        const emptyCell = stockCell("No products have been added to this business yet.", "table-empty");
        emptyCell.colSpan = 5;
        emptyRow.append(emptyCell);
        productsBody.append(emptyRow);
      }
      data.products.forEach((product) => {
        const option = document.createElement("option");
        option.value = product.product_id;
        option.textContent = `${product.product_name} · ${product.quantity} in stock`;
        productSelect.append(option);

        const row = document.createElement("tr");
        row.append(
          stockCell(product.product_name),
          stockCell(product.sku || "—"),
          stockCell(Number(product.quantity).toLocaleString()),
          stockCell(Number(product.reorder_level).toLocaleString())
        );
        const status = stockCell(product.quantity <= product.reorder_level ? "Low stock" : "In stock", product.quantity <= product.reorder_level ? "stock-low" : "stock-ok");
        row.append(status);
        productsBody.append(row);
      });
      if (selected && data.products.some((p) => String(p.product_id) === selected)) productSelect.value = selected;

      const historyBody = $("stockHistory");
      historyBody.replaceChildren();
      if (!data.movements.length) {
        const empty = stockCell("No stock movements recorded yet.", "table-empty");
        empty.colSpan = 6;
        historyBody.append(empty);
      }
      data.movements.forEach((movement) => {
        const row = document.createElement("tr");
        const date = movement.date ? new Date(movement.date).toLocaleString() : "—";
        const direction = movement.type === "increase" ? "Received" : "Issued";
        const sign = movement.type === "increase" ? "+" : "−";
        row.append(
          stockCell(date), stockCell(movement.product_name),
          stockCell(direction, movement.type === "increase" ? "stock-ok" : "stock-low"),
          stockCell(`${sign}${movement.quantity_changed}`),
          stockCell(Number(movement.new_quantity).toLocaleString()),
          stockCell(`${movement.reason} · ${movement.performed_by}`)
        );
        historyBody.append(row);
      });
      setMessage("stockMessage", "Stock records are up to date.", true);
    } catch (error) {
      setMessage("stockMessage", error.message || "Unable to load stock records.");
      if (error.status === 401) await signOut(true);
    }
  }

  $("stockMovementForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!currentBusiness) return;
    const button = $("saveStockMovementBtn");
    const productId = $("stockProduct").value;
    const quantity = Number($("stockQuantity").value);
    const reason = $("stockReason").value.trim();
    if (!productId || !Number.isInteger(quantity) || quantity <= 0 || !reason) {
      setMessage("stockMessage", "Choose a product, enter a whole-number quantity and provide a reason.");
      return;
    }
    button.disabled = true;
    button.textContent = "Saving movement…";
    setMessage("stockMessage", "Saving stock movement…", true);
    try {
      const result = await api(`/api/business/${encodeURIComponent(currentBusiness.business_id)}/stock/movements`, {
        method: "POST",
        body: JSON.stringify({
          product_id: Number(productId),
          type: $("stockMovementType").value,
          quantity,
          reason,
          notes: $("stockNotes").value.trim()
        })
      });
      $("stockMovementForm").reset();
      setMessage("stockMessage", `${result.message} ${result.product_name}: ${result.previous_quantity} → ${result.new_quantity}.`, true);
      await loadStock();
      await loadDashboard(currentBusiness.business_id);
    } catch (error) {
      setMessage("stockMessage", error.message || "Unable to save stock movement.");
      if (error.status === 401) await signOut(true);
    } finally {
      button.disabled = false;
      button.textContent = "Save stock movement";
    }
  });

  $("refreshStockBtn").addEventListener("click", loadStock);

  async function openBusiness(business) {
    setMessage("businessMessage", "Checking your access…", true);
    try {
      const access = await api(`/api/business/${encodeURIComponent(business.business_id)}/access-check`);
      currentBusiness = business;
      $("businessTitle").textContent = access.business_name || business.business_name || "Your business";
      $("welcomeText").textContent = `Welcome, ${currentUser?.full_name || "there"}. Your workspace is ready.`;
      $("roleValue").textContent = access.role || business.role || "Member";
      $("subscriptionValue").textContent = access.subscription_status || business.subscription_status || "—";
      showView("dashboardView");
      await loadDashboard(business.business_id);
      await loadStock();
    } catch (error) {
      setMessage("businessMessage", error.message || "Unable to verify business access.");
      if (error.status === 401) await signOut(true);
    }
  }

  async function signOut(showLogin = true) {
    clearSession();
    $("password").value = "";
    setMessage("loginMessage", "");
    if (showLogin) showView("loginView");
  }

  $("loginForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = $("loginBtn");
    const email = $("email").value.trim();
    const password = $("password").value;
    if (!email || !password) {
      setMessage("loginMessage", "Enter your email and password.");
      return;
    }
    button.disabled = true;
    button.textContent = "Signing in…";
    setMessage("loginMessage", "");
    try {
      const result = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password })
      });
      if (!result.token || !result.user) throw new Error("The server returned an incomplete login response.");
      saveSession(result);
      $("password").value = "";
      if (businesses.length === 1) await openBusiness(businesses[0]);
      else {
        renderBusinesses();
        showView("businessView");
      }
    } catch (error) {
      setMessage("loginMessage", error.message || "Unable to sign in. Please try again.");
    } finally {
      button.disabled = false;
      button.innerHTML = 'Sign in <span>→</span>';
    }
  });

  $("togglePassword").addEventListener("click", () => {
    const input = $("password");
    const visible = input.type === "password";
    input.type = visible ? "text" : "password";
    $("togglePassword").textContent = visible ? "Hide" : "Show";
  });

  $("logoutBtn").addEventListener("click", () => signOut(true));
  $("switchBusinessBtn").addEventListener("click", () => {
    renderBusinesses();
    showView("businessView");
  });
  $("refreshDashboardBtn").addEventListener("click", () => {
    if (currentBusiness) loadDashboard(currentBusiness.business_id);
  });

  async function restoreSession() {
    if (!sessionToken) return;
    try {
      const verified = await api("/api/auth/verify");
      currentUser = verified.user;
      businesses = JSON.parse(sessionStorage.getItem(BUSINESSES_KEY) || "[]");
      if (!businesses.length) {
        await signOut(true);
        return;
      }
      if (businesses.length === 1) await openBusiness(businesses[0]);
      else {
        renderBusinesses();
        showView("businessView");
      }
    } catch {
      clearSession();
      showView("loginView");
      setMessage("loginMessage", "Your session has expired. Please sign in again.");
    }
  }

  restoreSession();
})();
