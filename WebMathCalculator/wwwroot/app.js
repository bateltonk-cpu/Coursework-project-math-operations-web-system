(() => {
    const $ = id => document.getElementById(id);

    const state = {
        user: null
    };

    let authMode = "login";

    document.addEventListener("DOMContentLoaded", init);

    async function api(url, method = "GET", body = null) {
        const options = {
            method,
            headers: {},
            credentials: "same-origin"
        };

        if (body !== null) {
            options.headers["Content-Type"] = "application/json";
            options.body = JSON.stringify(body);
        }

        const response = await fetch(url, options);

        if (!response.ok) {
            let message = `Ошибка ${response.status}`;

            try {
                const data = await response.json();

                if (data.error) {
                    message = data.error;
                } else if (data.title) {
                    message = data.title;
                }
            } catch {
                // ignore
            }

            if (response.status === 401 && !url.includes("/api/login")) {
                showAuth();
            }

            if (response.status === 403) {
                message = "Недостаточно прав.";
            }

            throw new Error(message);
        }

        if (response.status === 204) {
            return null;
        }

        const text = await response.text();
        return text ? JSON.parse(text) : null;
    }

    async function init() {
        bindEvents();
        renderHistory();

        try {
            state.user = await api("/api/me");
            await showApp();
        } catch {
            showAuth();
        }
    }

    function bindEvents() {
        $("toggleAuthBtn").addEventListener("click", () => {
            authMode = authMode === "login" ? "register" : "login";
            updateAuthUi();
        });

        $("loginForm").addEventListener("submit", async event => {
            event.preventDefault();
            $("authMessage").textContent = "";

            try {
                state.user = await api("/api/login", "POST", {
                    name: $("loginName").value.trim(),
                    password: $("loginPassword").value
                });

                $("loginPassword").value = "";
                await showApp();
            } catch (error) {
                $("authMessage").textContent = error.message;
            }
        });

        $("registerForm").addEventListener("submit", async event => {
            event.preventDefault();
            $("authMessage").textContent = "";

            try {
                await api("/api/register", "POST", {
                    name: $("registerName").value.trim(),
                    password: $("registerPassword").value
                });

                state.user = await api("/api/login", "POST", {
                    name: $("registerName").value.trim(),
                    password: $("registerPassword").value
                });

                $("registerPassword").value = "";
                await showApp();
            } catch (error) {
                $("authMessage").textContent = error.message;
            }
        });

        $("logoutBtn").addEventListener("click", async () => {
            try {
                await api("/api/logout", "POST");
            } catch {
                // ignore
            }

            state.user = null;
            showAuth();
        });

        $("calculateBtn").addEventListener("click", calculate);

        $("expression").addEventListener("keydown", event => {
            if (event.key === "Enter") {
                calculate();
            }
        });

        $("clearBtn").addEventListener("click", clearExpression);
        $("backspaceBtn").addEventListener("click", backspaceExpression);
        $("resetBtn").addEventListener("click", resetCalculation);
        $("clearHistoryBtn").addEventListener("click", clearHistory);

        $("categorySelect").addEventListener("change", loadOperations);

        $("addCategoryForm").addEventListener("submit", async event => {
            event.preventDefault();

            try {
                await api("/api/categories", "POST", {
                    name: $("newCategoryName").value.trim()
                });

                $("newCategoryName").value = "";
                await loadCategories();
                await renderAdminCategories();
            } catch (error) {
                alert(error.message);
            }
        });

        $("addOperationForm").addEventListener("submit", async event => {
            event.preventDefault();

            try {
                await api("/api/operations", "POST", {
                    categoryId: Number($("operationCategorySelect").value),
                    name: $("newOperationName").value.trim(),
                    imageUrl: $("newOperationImage").value.trim() || null
                });

                $("newOperationName").value = "";
                $("newOperationImage").value = "";

                await loadOperations();
                await renderAdminOperations();
            } catch (error) {
                alert(error.message);
            }
        });
    }

    function showAuth() {
        $("authSection").classList.remove("hidden");
        $("appSection").classList.add("hidden");
        $("userInfo").classList.add("hidden");
        updateAuthUi();
    }

    function updateAuthUi() {
        if (authMode === "login") {
            $("authTitle").textContent = "Вход";
            $("loginForm").classList.remove("hidden");
            $("registerForm").classList.add("hidden");
            $("toggleAuthBtn").textContent = "Нет аккаунта? Регистрация";
        } else {
            $("authTitle").textContent = "Регистрация";
            $("loginForm").classList.add("hidden");
            $("registerForm").classList.remove("hidden");
            $("toggleAuthBtn").textContent = "Уже есть аккаунт? Вход";
        }
    }

    async function showApp() {
        $("authSection").classList.add("hidden");
        $("appSection").classList.remove("hidden");
        $("userInfo").classList.remove("hidden");

        $("userName").textContent = state.user.name;
        $("userRole").textContent = state.user.role === "organizer" ? "Администратор" : "Пользователь";

        if (state.user.role === "organizer") {
            $("adminSection").classList.remove("hidden");
        } else {
            $("adminSection").classList.add("hidden");
        }

        await loadCategories();

        if (state.user.role === "organizer") {
            await renderAdminCategories();
            await renderAdminOperations();
        }

        renderHistory();
    }

    async function loadCategories() {
        const categories = await api("/api/categories");

        fillSelect($("categorySelect"), categories, true);
        fillSelect($("operationCategorySelect"), categories, false);

        await loadOperations();
    }

    function fillSelect(select, categories, includeAll) {
        select.innerHTML = "";

        if (includeAll) {
            select.add(new Option("Все категории", ""));
        }

        categories.forEach(category => {
            select.add(new Option(category.name, category.id));
        });
    }

    async function loadOperations() {
        const categoryId = $("categorySelect").value;
        const url = categoryId
            ? `/api/operations?categoryId=${encodeURIComponent(categoryId)}`
            : "/api/operations";

        const operations = await api(url);
        renderOperations(operations);
    }

    function renderOperations(operations) {
        const list = $("operationsList");
        list.innerHTML = "";

        operations.forEach(operation => {
            const item = document.createElement("li");

            const name = document.createElement("span");
            name.className = "op-name";

            if (operation.imageUrl) {
                const image = document.createElement("img");
                image.src = operation.imageUrl;
                image.className = "op-image";
                name.appendChild(image);
            }

            name.appendChild(document.createTextNode(operation.name));

            const button = document.createElement("button");
            button.textContent = "Вставить";
            button.addEventListener("click", () => {
                insertToken(operation.insertToken || operation.name);
            });

            item.appendChild(name);
            item.appendChild(button);
            list.appendChild(item);
        });
    }

    function insertToken(token) {
        if (!token) {
            return;
        }

        const lower = token.toLowerCase();

        if (lower === "clear") {
            clearExpression();
            return;
        }

        if (lower === "backspace") {
            backspaceExpression();
            return;
        }

        if (lower === "reset") {
            resetCalculation();
            return;
        }

        const input = $("expression");

        const isFunction =
            /^[a-z][a-z0-9]*$/i.test(token) &&
            !["pi", "e"].includes(lower);

        const textToInsert = isFunction ? `${token}(` : token;

        input.value += textToInsert;
        input.focus();
    }

    async function calculate() {
        $("calcError").textContent = "";
        $("result").textContent = "";

        const expression = $("expression").value.trim();

        if (!expression) {
            return;
        }

        try {
            const data = await api("/api/calculate", "POST", {
                expression,
                useDegrees: $("useDegrees").checked
            });

            $("result").textContent = `Результат: ${formatNumber(data.result)}`;
            addHistory(expression, data.result);
        } catch (error) {
            $("calcError").textContent = error.message;
        }
    }

    function clearExpression() {
        $("expression").value = "";
        $("result").textContent = "";
        $("calcError").textContent = "";
        $("expression").focus();
    }

    function backspaceExpression() {
        const input = $("expression");
        input.value = input.value.slice(0, -1);
        input.focus();
    }

    function resetCalculation() {
        clearExpression();
        $("useDegrees").checked = false;
    }

    function formatNumber(value) {
        if (typeof value !== "number" || !isFinite(value)) {
            return String(value);
        }

        return Number(value.toPrecision(12)).toString();
    }

    async function renderAdminCategories() {
        const categories = await api("/api/categories");
        const list = $("adminCategories");
        list.innerHTML = "";

        categories.forEach(category => {
            const item = document.createElement("li");

            const name = document.createElement("span");
            name.textContent = category.name;

            const button = document.createElement("button");
            button.textContent = "Удалить";

            button.addEventListener("click", async () => {
                if (!confirm(`Удалить категорию "${category.name}" вместе с её операциями?`)) {
                    return;
                }

                try {
                    await api(`/api/categories/${category.id}`, "DELETE");
                    await loadCategories();
                    await renderAdminCategories();
                    await renderAdminOperations();
                } catch (error) {
                    alert(error.message);
                }
            });

            item.appendChild(name);
            item.appendChild(button);
            list.appendChild(item);
        });
    }

    async function renderAdminOperations() {
        const operations = await api("/api/operations");
        const list = $("adminOperations");
        list.innerHTML = "";

        operations.forEach(operation => {
            const item = document.createElement("li");

            const name = document.createElement("span");
            name.textContent = `${operation.categoryName}: ${operation.name}`;

            const button = document.createElement("button");
            button.textContent = "Удалить";

            button.addEventListener("click", async () => {
                if (!confirm(`Удалить операцию "${operation.name}"?`)) {
                    return;
                }

                try {
                    await api(`/api/operations/${operation.id}`, "DELETE");
                    await loadOperations();
                    await renderAdminOperations();
                } catch (error) {
                    alert(error.message);
                }
            });

            item.appendChild(name);
            item.appendChild(button);
            list.appendChild(item);
        });
    }

    function getHistory() {
        try {
            return JSON.parse(localStorage.getItem("calc-history") || "[]");
        } catch {
            return [];
        }
    }

    function saveHistory(items) {
        localStorage.setItem("calc-history", JSON.stringify(items.slice(0, 20)));
    }

    function addHistory(expression, result) {
        const items = getHistory();

        items.unshift({
            expression,
            result,
            date: new Date().toISOString()
        });

        saveHistory(items);
        renderHistory();
    }

    function renderHistory() {
        const list = $("historyList");

        if (!list) {
            return;
        }

        list.innerHTML = "";

        getHistory().forEach(item => {
            const li = document.createElement("li");
            li.textContent = `${item.expression} = ${formatNumber(item.result)}`;
            list.appendChild(li);
        });
    }

    function clearHistory() {
        localStorage.removeItem("calc-history");
        renderHistory();
    }
})();