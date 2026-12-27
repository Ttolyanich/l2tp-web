// ==============================================================================
// L2TP Hub - Frontend Application Logic (Safe DOM, CSRF, Accessibility)
// ==============================================================================
(function () {
    'use strict';

    const USER_ROLE = document.body.dataset.userRole || 'employee';
    const IS_ADMIN = USER_ROLE === 'admin';

    let allClients = [];
    let currentTab = 'clients';
    let activeConfigKey = 'ipsec.conf';
    let currentCredData = null;
    let lastFocusedBeforeModal = null;
    let toastTimer = null;

    const TAB_TITLES = {
        clients: 'Реестр клиентов L2TP',
        audit: 'Журнал аудита',
        services: 'Состояние служб',
        'server-config': 'Конфигурация сервера',
        users: 'Пользователи и роли',
    };

    // ==========================================================================
    // Security & Network Helpers
    // ==========================================================================
    function getCsrfToken() {
        const meta = document.querySelector('meta[name="csrf-token"]');
        return meta ? meta.getAttribute('content') || '' : '';
    }

    async function apiFetch(url, options = {}) {
        const method = (options.method || 'GET').toUpperCase();
        const headers = Object.assign({}, options.headers || {});
        if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
            headers['X-CSRF-Token'] = getCsrfToken();
            if (options.body && !headers['Content-Type']) {
                headers['Content-Type'] = 'application/json';
            }
        }
        return fetch(url, Object.assign({}, options, { method, headers }));
    }

    function showToast(message, type = 'info') {
        const toast = document.getElementById('toastNotification');
        if (!toast) return;
        toast.textContent = message;
        toast.className = `toast-notification show ${type}`;
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(() => {
            toast.classList.remove('show');
        }, 3200);
    }

    async function copyToClipboard(text) {
        if (!text) return false;
        if (window.isSecureContext && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
            try {
                await navigator.clipboard.writeText(text);
                return true;
            } catch (e) {
                // Fall back to execCommand below
            }
        }
        try {
            const textarea = document.createElement('textarea');
            textarea.value = text;
            textarea.style.position = 'fixed';
            textarea.style.top = '0';
            textarea.style.left = '0';
            textarea.style.width = '2em';
            textarea.style.height = '2em';
            textarea.style.opacity = '0';
            textarea.setAttribute('readonly', '');
            document.body.appendChild(textarea);
            textarea.focus();
            textarea.select();
            textarea.setSelectionRange(0, textarea.value.length);
            const ok = document.execCommand('copy');
            document.body.removeChild(textarea);
            return ok;
        } catch (err) {
            return false;
        }
    }

    // Safe SVG icon builder (zero innerHTML)
    function createSvgIcon(paths, size = 14) {
        const ns = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(ns, 'svg');
        svg.setAttribute('aria-hidden', 'true');
        svg.setAttribute('width', String(size));
        svg.setAttribute('height', String(size));
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '2');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        paths.forEach((spec) => {
            const el = document.createElementNS(ns, spec.tag);
            Object.entries(spec.attrs).forEach(([k, v]) => el.setAttribute(k, v));
            svg.appendChild(el);
        });
        return svg;
    }

    const ICONS = {
        key: () =>
            createSvgIcon([
                { tag: 'path', attrs: { d: 'M21 2l-2 2m-1.5 1.5L14 9l-1.5-1.5M10 14a4 4 0 1 1-8 0 4 4 0 0 1 8 0z' } },
            ]),
        bolt: () =>
            createSvgIcon([
                { tag: 'polygon', attrs: { points: '13 2 3 14 12 14 11 22 21 10 12 10 13 2' } },
            ]),
        edit: () =>
            createSvgIcon([
                { tag: 'path', attrs: { d: 'M12 20h9' } },
                { tag: 'path', attrs: { d: 'M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z' } },
            ]),
        pause: () =>
            createSvgIcon([
                { tag: 'rect', attrs: { x: '6', y: '4', width: '4', height: '16' } },
                { tag: 'rect', attrs: { x: '14', y: '4', width: '4', height: '16' } },
            ]),
        play: () =>
            createSvgIcon([
                { tag: 'polygon', attrs: { points: '5 3 19 12 5 21 5 3' } },
            ]),
        trash: () =>
            createSvgIcon([
                { tag: 'polyline', attrs: { points: '3 6 5 6 21 6' } },
                { tag: 'path', attrs: { d: 'M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2' } },
            ]),
    };

    function formatBytes(bytes) {
        if (!bytes || bytes === 0) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
        const i = Math.min(sizes.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
        return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
    }

    function generateRandomSecret(length, alphabet) {
        const arr = new Uint32Array(length);
        window.crypto.getRandomValues(arr);
        let result = '';
        for (let i = 0; i < length; i++) {
            result += alphabet[arr[i] % alphabet.length];
        }
        return result;
    }

    // ==========================================================================
    // Modal Helpers (Accessible Focus & Escape/Overlay Dismiss)
    // ==========================================================================
    function openModal(modalId) {
        const modal = document.getElementById(modalId);
        if (!modal) return;
        lastFocusedBeforeModal = document.activeElement;
        modal.classList.remove('hidden');
        const focusable = modal.querySelector('input:not([type="hidden"]):not(:disabled), textarea, select, button');
        if (focusable) focusable.focus();
    }

    function closeModal(modalId) {
        const modal = document.getElementById(modalId);
        if (!modal || modal.classList.contains('hidden')) return;
        modal.classList.add('hidden');
        if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === 'function') {
            lastFocusedBeforeModal.focus();
            lastFocusedBeforeModal = null;
        }
    }

    function closeAllModals() {
        ['clientModal', 'credentialsModal', 'importModal'].forEach(closeModal);
    }

    // ==========================================================================
    // Theme, Palette, Layout & Mobile Sidebar
    // ==========================================================================
    function toggleMobileSidebar(show) {
        const sidebar = document.getElementById('sidebarNav');
        const backdrop = document.getElementById('mobileBackdrop');
        const openBtn = document.getElementById('mobileMenuOpenBtn');
        if (!sidebar || !backdrop) return;
        sidebar.classList.toggle('open', show);
        backdrop.classList.toggle('open', show);
        if (openBtn) openBtn.setAttribute('aria-expanded', String(show));
    }

    function initThemeAndUI() {
        const themeToggleBtn = document.getElementById('theme-toggle');
        if (themeToggleBtn) {
            const sunIcon = themeToggleBtn.querySelector('.sun-icon');
            const moonIcon = themeToggleBtn.querySelector('.moon-icon');
            const syncThemeIcons = (isLight) => {
                if (sunIcon) sunIcon.classList.toggle('hidden', isLight);
                if (moonIcon) moonIcon.classList.toggle('hidden', !isLight);
            };
            syncThemeIcons(document.documentElement.classList.contains('light-theme'));
            themeToggleBtn.addEventListener('click', () => {
                const isLight = document.documentElement.classList.toggle('light-theme');
                localStorage.setItem('theme', isLight ? 'light' : 'dark');
                syncThemeIcons(isLight);
            });
        }

        const paletteBtn = document.getElementById('palette-toggle-btn');
        const paletteMenu = document.getElementById('paletteMenu');
        if (paletteBtn && paletteMenu) {
            const savedPalette = localStorage.getItem('theme_palette') || 'classic';
            const updatePaletteUI = (p) => {
                paletteMenu.querySelectorAll('.palette-option').forEach((btn) => {
                    btn.classList.toggle('active', btn.dataset.paletteVal === p);
                });
            };
            updatePaletteUI(savedPalette);
            paletteBtn.addEventListener('click', (e) => {
                e.stopPropagation();
                const isHidden = paletteMenu.classList.toggle('hidden');
                paletteBtn.setAttribute('aria-expanded', String(!isHidden));
            });
            paletteMenu.querySelectorAll('.palette-option').forEach((btn) => {
                btn.addEventListener('click', () => {
                    const p = btn.dataset.paletteVal;
                    document.documentElement.setAttribute('data-palette', p);
                    localStorage.setItem('theme_palette', p);
                    updatePaletteUI(p);
                    paletteMenu.classList.add('hidden');
                    paletteBtn.setAttribute('aria-expanded', 'false');
                });
            });
            document.addEventListener('click', (e) => {
                if (!paletteMenu.contains(e.target) && !paletteBtn.contains(e.target)) {
                    paletteMenu.classList.add('hidden');
                    paletteBtn.setAttribute('aria-expanded', 'false');
                }
            });
        }

        const layoutToggle = document.getElementById('layout-toggle');
        if (layoutToggle) {
            const expandIcon = layoutToggle.querySelector('.expand-icon');
            const compressIcon = layoutToggle.querySelector('.compress-icon');
            const updateLayoutIcons = (isCompact) => {
                layoutToggle.title = isCompact ? 'На всю ширину' : 'Компактный вид';
                if (expandIcon) expandIcon.classList.toggle('hidden', !isCompact);
                if (compressIcon) compressIcon.classList.toggle('hidden', isCompact);
            };
            updateLayoutIcons(localStorage.getItem('layout_width') === 'compact');
            layoutToggle.addEventListener('click', () => {
                const isCompact = document.documentElement.classList.toggle('layout-compact');
                localStorage.setItem('layout_width', isCompact ? 'compact' : 'full');
                updateLayoutIcons(isCompact);
            });
        }

        const openMenuBtn = document.getElementById('mobileMenuOpenBtn');
        const closeMenuBtn = document.getElementById('mobileMenuCloseBtn');
        const mobileBackdrop = document.getElementById('mobileBackdrop');
        if (openMenuBtn) openMenuBtn.addEventListener('click', () => toggleMobileSidebar(true));
        if (closeMenuBtn) closeMenuBtn.addEventListener('click', () => toggleMobileSidebar(false));
        if (mobileBackdrop) mobileBackdrop.addEventListener('click', () => toggleMobileSidebar(false));

        document.querySelectorAll('.sidebar-nav-item[data-tab]').forEach((btn) => {
            btn.addEventListener('click', () => switchNavTab(btn.dataset.tab));
        });

        document.querySelectorAll('.modal-overlay').forEach((overlay) => {
            overlay.addEventListener('click', (e) => {
                if (e.target === overlay) closeModal(overlay.id);
            });
        });

        document.querySelectorAll('[data-close-modal]').forEach((btn) => {
            btn.addEventListener('click', () => closeModal(btn.dataset.closeModal));
        });

        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                closeAllModals();
                toggleMobileSidebar(false);
            }
        });

        const logoutBtn = document.getElementById('logoutBtn');
        if (logoutBtn) logoutBtn.addEventListener('click', handleLogout);

        const searchInput = document.getElementById('searchInput');
        if (searchInput) searchInput.addEventListener('input', renderClientsTable);

        const refreshAuditBtn = document.getElementById('refreshAuditBtn');
        if (refreshAuditBtn) refreshAuditBtn.addEventListener('click', loadAuditLogs);

        if (IS_ADMIN) {
            const advBtn = document.getElementById('advClientOptionsBtn');
            if (advBtn) {
                advBtn.addEventListener('click', () => {
                    const sec = document.getElementById('inlineAdvancedOptions');
                    if (!sec) return;
                    const isHidden = sec.classList.toggle('hidden');
                    advBtn.setAttribute('aria-expanded', String(!isHidden));
                    advBtn.textContent = isHidden ? 'Дополнительные параметры' : 'Скрыть параметры';
                });
            }

            const inlineForm = document.getElementById('inlineClientForm');
            if (inlineForm) inlineForm.addEventListener('submit', handleInlineClientSubmit);

            const inlineNextIpBtn = document.getElementById('inlineNextIpBtn');
            if (inlineNextIpBtn) inlineNextIpBtn.addEventListener('click', () => fetchNextIp('inlineClientIp'));

            const inlineGenPassBtn = document.getElementById('inlineGenPassBtn');
            if (inlineGenPassBtn) {
                inlineGenPassBtn.addEventListener('click', () => {
                    const el = document.getElementById('inlineClientPassword');
                    if (el) el.value = generateRandomSecret(16, 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*()-_+=');
                });
            }

            const modalNextIpBtn = document.getElementById('modalNextIpBtn');
            if (modalNextIpBtn) modalNextIpBtn.addEventListener('click', () => fetchNextIp('clientAssignedIp'));

            const modalGenPassBtn = document.getElementById('modalGenPassBtn');
            if (modalGenPassBtn) {
                modalGenPassBtn.addEventListener('click', () => {
                    const el = document.getElementById('clientPassword');
                    if (el) el.value = generateRandomSecret(16, 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*()-_+=');
                });
            }

            const clientForm = document.getElementById('clientForm');
            if (clientForm) clientForm.addEventListener('submit', handleClientSubmit);

            document.querySelectorAll('[data-copy-target]').forEach((btn) => {
                btn.addEventListener('click', () => copyText(btn.dataset.copyTarget));
            });

            const copyAllCredsBtn = document.getElementById('copyAllCredsBtn');
            if (copyAllCredsBtn) copyAllCredsBtn.addEventListener('click', copyAllCredentials);

            const serviceRestartBtn = document.getElementById('serviceRestartBtn');
            if (serviceRestartBtn) serviceRestartBtn.addEventListener('click', restartServicesAction);

            const restartServicesCardBtn = document.getElementById('restartServicesCardBtn');
            if (restartServicesCardBtn) restartServicesCardBtn.addEventListener('click', restartServicesAction);

            const openImportModalBtn = document.getElementById('openImportModalBtn');
            if (openImportModalBtn) {
                openImportModalBtn.addEventListener('click', () => {
                    const ta = document.getElementById('importSecretsText');
                    if (ta) ta.value = '';
                    openModal('importModal');
                });
            }

            const processImportBtn = document.getElementById('processImportBtn');
            if (processImportBtn) processImportBtn.addEventListener('click', processImportSecrets);

            const reloadServerConfigBtn = document.getElementById('reloadServerConfigBtn');
            if (reloadServerConfigBtn) reloadServerConfigBtn.addEventListener('click', loadServerConfigForm);

            const serverConfigForm = document.getElementById('serverConfigForm');
            if (serverConfigForm) serverConfigForm.addEventListener('submit', handleServerConfigSubmit);

            const generatePskBtn = document.getElementById('generatePskBtn');
            if (generatePskBtn) {
                generatePskBtn.addEventListener('click', () => {
                    const el = document.getElementById('cfgIpsecPsk');
                    if (el) el.value = generateRandomSecret(24, 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*()-_+=');
                });
            }

            document.querySelectorAll('.config-tab-btn[data-config-key]').forEach((btn) => {
                btn.addEventListener('click', () => loadConfigFile(btn.dataset.configKey));
            });

            const saveRawConfigBtn = document.getElementById('saveRawConfigBtn');
            if (saveRawConfigBtn) saveRawConfigBtn.addEventListener('click', saveActiveConfig);

            const refreshUsersBtn = document.getElementById('refreshUsersBtn');
            if (refreshUsersBtn) refreshUsersBtn.addEventListener('click', loadUsersTable);
        }
    }

    // ==========================================================================
    // Tab Navigation
    // ==========================================================================
    function switchNavTab(tabName) {
        currentTab = tabName;
        toggleMobileSidebar(false);

        const sectionMap = {
            clients: 'tabSectionClients',
            audit: 'tabSectionAudit',
            services: 'tabSectionServices',
            'server-config': 'tabSectionServerConfig',
            users: 'tabSectionUsers',
        };

        document.querySelectorAll('.sidebar-nav-item[data-tab]').forEach((btn) => {
            const isActive = btn.dataset.tab === tabName;
            btn.classList.toggle('active', isActive);
            if (isActive) {
                btn.setAttribute('aria-current', 'page');
            } else {
                btn.removeAttribute('aria-current');
            }
        });

        Object.entries(sectionMap).forEach(([key, secId]) => {
            const el = document.getElementById(secId);
            if (el) el.classList.toggle('hidden', key !== tabName);
        });

        const heading = document.getElementById('workspaceHeading');
        if (heading && TAB_TITLES[tabName]) {
            heading.textContent = TAB_TITLES[tabName];
        }

        if (tabName === 'server-config' && IS_ADMIN) {
            loadServerConfigForm();
            loadConfigFile(activeConfigKey);
        } else if (tabName === 'audit') {
            loadAuditLogs();
        } else if (tabName === 'users' && IS_ADMIN) {
            loadUsersTable();
        } else if (tabName === 'services') {
            loadServiceStatus();
        }
    }

    // ==========================================================================
    // Clients Table & Actions (Pure Safe DOM)
    // ==========================================================================
    async function loadClients(silent = false) {
        try {
            const res = await apiFetch('/api/clients');
            if (res.status === 401) {
                window.location.href = '/login';
                return;
            }
            const data = await res.json();
            if (res.ok) {
                allClients = data.clients || [];
                updateClientStats();
                renderClientsTable();
            }
        } catch (err) {
            if (!silent) showToast('Ошибка загрузки списка клиентов', 'error');
        }
    }

    function updateClientStats() {
        const total = allClients.length;
        const online = allClients.filter((c) => c.online).length;

        const elTotal = document.getElementById('statTotalClients');
        const elOnline = document.getElementById('statOnlineClients');
        const elBadge = document.getElementById('clientCounterBadge');

        if (elTotal) elTotal.textContent = String(total);
        if (elOnline) elOnline.textContent = String(online);
        if (elBadge) elBadge.textContent = `${total} клиентов (${online} онлайн)`;
    }

    function setEmptyTableRow(tbody, colSpan, message, isError = false) {
        tbody.replaceChildren();
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = colSpan;
        td.className = 'table-empty-cell';
        if (isError) td.style.color = 'var(--danger)';
        td.textContent = message;
        tr.appendChild(td);
        tbody.appendChild(tr);
    }

    function renderClientsTable() {
        const tbody = document.getElementById('clientsTableBody');
        if (!tbody) return;

        const colCount = IS_ADMIN ? 7 : 6;
        const searchInput = document.getElementById('searchInput');
        const searchVal = searchInput ? searchInput.value.toLowerCase().trim() : '';

        const filtered = allClients.filter((c) => {
            if (!searchVal) return true;
            return (
                (c.username || '').toLowerCase().includes(searchVal) ||
                (c.description || '').toLowerCase().includes(searchVal) ||
                (c.assigned_ip || '').toLowerCase().includes(searchVal)
            );
        });

        const elBadge = document.getElementById('clientCounterBadge');
        if (elBadge) {
            const onlineCount = allClients.filter((c) => c.online).length;
            elBadge.textContent = searchVal
                ? `${filtered.length} из ${allClients.length} клиентов`
                : `${allClients.length} клиентов (${onlineCount} онлайн)`;
        }

        if (filtered.length === 0) {
            setEmptyTableRow(
                tbody,
                colCount,
                searchVal ? `По запросу «${searchVal}» ничего не найдено` : 'Клиенты не найдены'
            );
            return;
        }

        const frag = document.createDocumentFragment();
        filtered.forEach((c) => {
            const tr = document.createElement('tr');
            if (!c.enabled) tr.classList.add('row-disabled');
            if (IS_ADMIN) {
                tr.classList.add('client-row-interactive');
                tr.title = 'Нажмите, чтобы открыть реквизиты подключения';
                tr.addEventListener('click', (e) => {
                    if (e.target.closest('button, a, input, select, textarea')) return;
                    showCredentials(c.username);
                });
            }

            // 1. Status dot column (desktop)
            const tdStatus = document.createElement('td');
            tdStatus.className = 'cell-status';
            const dot = document.createElement('span');
            dot.className = c.online
                ? 'status-indicator-dot online'
                : !c.enabled
                  ? 'status-indicator-dot disabled'
                  : 'status-indicator-dot offline';
            dot.title = c.online ? 'Онлайн' : !c.enabled ? 'Отключен' : 'Оффлайн';
            tdStatus.appendChild(dot);
            tr.appendChild(tdStatus);

            // 2. Username + device label (primary cell on mobile)
            const tdUser = document.createElement('td');
            tdUser.className = 'cell-primary';
            tdUser.dataset.label = 'Учетная запись';
            const nameWrap = document.createElement('div');
            nameWrap.className = 'client-name-wrap';

            const mobileDot = document.createElement('span');
            mobileDot.className = `${dot.className} mobile-status-dot`;
            mobileDot.setAttribute('aria-hidden', 'true');
            nameWrap.appendChild(mobileDot);

            const nameEl = document.createElement('span');
            nameEl.className = 'client-name-link';
            nameEl.textContent = c.username;
            nameWrap.appendChild(nameEl);

            if (c.device_type === 'synology' || c.device_type === 'mikrotik') {
                const tag = document.createElement('span');
                tag.className = `device-tag ${c.device_type}`;
                tag.textContent = c.device_type === 'synology' ? 'Synology' : 'MikroTik';
                nameWrap.appendChild(tag);
            }
            tdUser.appendChild(nameWrap);
            tr.appendChild(tdUser);

            // 3. Description
            const tdDesc = document.createElement('td');
            tdDesc.dataset.label = 'Описание';
            const descSpan = document.createElement('span');
            descSpan.className = 'text-muted';
            descSpan.textContent = c.description || '-';
            tdDesc.appendChild(descSpan);
            tr.appendChild(tdDesc);

            // 4. Assigned IP
            const tdIp = document.createElement('td');
            tdIp.dataset.label = 'Выделенный IP';
            const ipCode = document.createElement('code');
            ipCode.className = 'tabular-nums';
            ipCode.textContent = c.assigned_ip;
            tdIp.appendChild(ipCode);
            tr.appendChild(tdIp);

            // 5. Interface
            const tdIf = document.createElement('td');
            tdIf.dataset.label = 'Интерфейс';
            const ifSpan = document.createElement('span');
            ifSpan.className = 'font-mono text-muted tabular-nums';
            ifSpan.textContent = c.online ? c.interface : '-';
            tdIf.appendChild(ifSpan);
            tr.appendChild(tdIf);

            // 6. Traffic
            const tdTraffic = document.createElement('td');
            tdTraffic.dataset.label = 'Трафик';
            const trafficSpan = document.createElement('span');
            trafficSpan.className = 'traffic-cell';
            const rxSpan = document.createElement('span');
            rxSpan.className = 'traffic-rx';
            rxSpan.textContent = `↓ ${formatBytes(c.rx_bytes)}`;
            const sep = document.createTextNode(' / ');
            const txSpan = document.createElement('span');
            txSpan.className = 'traffic-tx';
            txSpan.textContent = `↑ ${formatBytes(c.tx_bytes)}`;
            trafficSpan.append(rxSpan, sep, txSpan);
            tdTraffic.appendChild(trafficSpan);
            tr.appendChild(tdTraffic);

            // 7. Admin actions
            if (IS_ADMIN) {
                const tdActions = document.createElement('td');
                tdActions.className = 'cell-actions';
                const group = document.createElement('div');
                group.className = 'actions-group';

                const addActionBtn = (label, iconFn, onClick, extraClass = '') => {
                    const btn = document.createElement('button');
                    btn.type = 'button';
                    btn.className = `btn-action-icon${extraClass ? ' ' + extraClass : ''}`;
                    btn.title = label;
                    btn.setAttribute('aria-label', `${label}: ${c.username}`);
                    btn.appendChild(iconFn());
                    btn.addEventListener('click', (e) => {
                        e.stopPropagation();
                        onClick();
                    });
                    group.appendChild(btn);
                };

                addActionBtn('Реквизиты подключения', ICONS.key, () => showCredentials(c.username));
                if (c.online) {
                    addActionBtn('Сбросить туннель', ICONS.bolt, () => disconnectTunnel(c.assigned_ip), 'warning');
                }
                addActionBtn('Редактировать', ICONS.edit, () => openEditClientModal(c));
                addActionBtn(
                    c.enabled ? 'Отключить клиента' : 'Включить клиента',
                    c.enabled ? ICONS.pause : ICONS.play,
                    () => toggleClient(c.id)
                );
                addActionBtn('Удалить клиента', ICONS.trash, () => deleteClient(c.id, c.username), 'danger');

                tdActions.appendChild(group);
                tr.appendChild(tdActions);
            }

            frag.appendChild(tr);
        });

        tbody.replaceChildren(frag);
    }

    async function fetchNextIp(targetId) {
        if (!IS_ADMIN) return;
        try {
            const res = await apiFetch('/api/clients/next-ip');
            const data = await res.json();
            if (res.ok && data.next_ip) {
                const el = document.getElementById(targetId);
                if (el) el.value = data.next_ip;
            }
        } catch (err) {
            // Ignore transient polling error
        }
    }

    async function handleInlineClientSubmit(e) {
        e.preventDefault();
        const userEl = document.getElementById('inlineClientUsername');
        const ipEl = document.getElementById('inlineClientIp');
        const passEl = document.getElementById('inlineClientPassword');
        const descEl = document.getElementById('inlineClientDesc');
        const devEl = document.getElementById('inlineClientDevice');
        const msgEl = document.getElementById('inlineActionMsg');
        const btn = document.getElementById('createInlineClientBtn');

        const username = userEl ? userEl.value.trim() : '';
        const assigned_ip = ipEl ? ipEl.value.trim() : '';
        const password = passEl ? passEl.value : '';
        const description = descEl ? descEl.value.trim() : '';
        const device_type = devEl ? devEl.value : 'synology';

        const showInlineStatus = (text, kind) => {
            if (!msgEl) return;
            msgEl.textContent = text;
            msgEl.className = `status-msg ${kind}`;
            msgEl.classList.remove('hidden');
        };

        if (!username) {
            showInlineStatus('Укажите логин клиента', 'error');
            return;
        }

        if (btn) btn.disabled = true;
        try {
            const res = await apiFetch('/api/clients', {
                method: 'POST',
                body: JSON.stringify({ username, assigned_ip, password, description, device_type }),
            });
            const data = await res.json();
            if (res.ok && data.success) {
                if (userEl) userEl.value = '';
                if (passEl) passEl.value = '';
                if (descEl) descEl.value = '';
                showInlineStatus(`Клиент ${username} успешно создан`, 'success');
                setTimeout(() => {
                    if (msgEl) msgEl.classList.add('hidden');
                }, 3500);
                loadClients();
                fetchNextIp('inlineClientIp');
                showCredentials(data.client.username);
            } else {
                showInlineStatus(data.error || 'Ошибка создания клиента', 'error');
            }
        } catch (err) {
            showInlineStatus('Ошибка связи с сервером', 'error');
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    function openEditClientModal(client) {
        document.getElementById('editClientId').value = String(client.id);
        document.getElementById('clientModalTitle').textContent = `Редактировать: ${client.username}`;
        document.getElementById('clientUsername').value = client.username;
        document.getElementById('clientUsername').disabled = true;
        document.getElementById('clientDescription').value = client.description || '';
        document.getElementById('clientDeviceType').value = client.device_type || 'synology';
        document.getElementById('clientAssignedIp').value = client.assigned_ip || '';
        document.getElementById('clientPassword').value = '';
        openModal('clientModal');
    }

    async function handleClientSubmit(e) {
        e.preventDefault();
        const saveBtn = document.getElementById('saveClientBtn');
        if (saveBtn) saveBtn.disabled = true;

        const id = document.getElementById('editClientId').value;
        const username = document.getElementById('clientUsername').value.trim();
        const description = document.getElementById('clientDescription').value.trim();
        const device_type = document.getElementById('clientDeviceType').value;
        const assigned_ip = document.getElementById('clientAssignedIp').value.trim();
        const password = document.getElementById('clientPassword').value;

        const isEdit = Boolean(id);
        const url = isEdit ? '/api/clients/update' : '/api/clients';
        const payload = isEdit
            ? { id: parseInt(id, 10), description, device_type, assigned_ip, password }
            : { username, description, device_type, assigned_ip, password };

        try {
            const res = await apiFetch(url, {
                method: 'POST',
                body: JSON.stringify(payload),
            });
            const data = await res.json();
            if (res.ok && data.success) {
                closeModal('clientModal');
                showToast('Данные клиента сохранены', 'success');
                loadClients();
                if (!isEdit) showCredentials(username);
            } else {
                showToast(data.error || 'Ошибка сохранения данных клиента', 'error');
            }
        } catch (err) {
            showToast('Ошибка связи с сервером', 'error');
        } finally {
            if (saveBtn) saveBtn.disabled = false;
        }
    }

    async function toggleClient(id) {
        try {
            const res = await apiFetch('/api/clients/toggle', {
                method: 'POST',
                body: JSON.stringify({ id }),
            });
            const data = await res.json();
            if (res.ok && data.success) {
                showToast(data.enabled ? 'Клиент включен' : 'Клиент отключен', 'success');
                loadClients();
            } else {
                showToast(data.error || 'Ошибка переключения статуса', 'error');
            }
        } catch (err) {
            showToast('Ошибка связи с сервером', 'error');
        }
    }

    async function deleteClient(id, username) {
        if (!window.confirm(`Удалить учетную запись ${username}? Активный туннель будет разорван.`)) {
            return;
        }
        try {
            const res = await apiFetch('/api/clients/delete', {
                method: 'POST',
                body: JSON.stringify({ id }),
            });
            const data = await res.json();
            if (res.ok && data.success) {
                showToast(`Клиент ${username} удален`, 'success');
                loadClients();
            } else {
                showToast(data.error || 'Ошибка удаления клиента', 'error');
            }
        } catch (err) {
            showToast('Ошибка связи с сервером', 'error');
        }
    }

    async function disconnectTunnel(assigned_ip) {
        if (!window.confirm(`Принудительно сбросить туннель для IP ${assigned_ip}?`)) {
            return;
        }
        try {
            const res = await apiFetch('/api/clients/disconnect', {
                method: 'POST',
                body: JSON.stringify({ assigned_ip }),
            });
            const data = await res.json();
            if (res.ok && data.success) {
                showToast(`Туннель ${assigned_ip} сброшен`, 'success');
                loadClients();
            } else {
                showToast(data.error || 'Не удалось сбросить туннель', 'error');
            }
        } catch (err) {
            showToast('Ошибка связи с сервером', 'error');
        }
    }

    // ==========================================================================
    // Credentials Modal
    // ==========================================================================
    async function showCredentials(username) {
        if (!IS_ADMIN) return;
        try {
            const res = await apiFetch(`/api/clients/${encodeURIComponent(username)}/credentials`);
            const data = await res.json();
            if (res.ok) {
                document.getElementById('credServer').textContent = data.server || '-';
                document.getElementById('credPsk').textContent = data.psk || '-';
                document.getElementById('credUsername').textContent = data.username || '-';
                document.getElementById('credPassword').textContent = data.password || '-';
                document.getElementById('credIp').textContent = data.assigned_ip || '-';
                currentCredData = data;
                openModal('credentialsModal');
            } else {
                showToast(data.error || 'Клиент не найден', 'error');
            }
        } catch (err) {
            showToast('Ошибка получения реквизитов', 'error');
        }
    }

    async function copyText(elemId) {
        const el = document.getElementById(elemId);
        if (!el) return;
        const text = el.textContent.trim();
        const ok = await copyToClipboard(text);
        showToast(ok ? 'Скопировано в буфер обмена' : 'Не удалось скопировать', ok ? 'success' : 'error');
    }

    async function copyAllCredentials() {
        if (!currentCredData) return;
        const c = currentCredData;
        const text = [
            'Реквизиты подключения L2TP/IPsec:',
            `Сервер: ${c.server}`,
            `Общий ключ (PSK): ${c.psk}`,
            `Пользователь: ${c.username}`,
            `Пароль: ${c.password}`,
            `Выделенный IP: ${c.assigned_ip}`,
            'Аутентификация: MS-CHAP v2',
            'Важно: в свойствах Synology DSM снимите галочку "Использовать шлюз удаленной сети".',
        ].join('\n');

        const ok = await copyToClipboard(text);
        showToast(
            ok ? 'Все реквизиты скопированы в буфер обмена' : 'Не удалось скопировать реквизиты',
            ok ? 'success' : 'error'
        );
    }

    // ==========================================================================
    // Server Configuration & Raw Editor
    // ==========================================================================
    async function loadConfigFile(key) {
        activeConfigKey = key;
        document.querySelectorAll('.config-tab-btn[data-config-key]').forEach((btn) => {
            btn.classList.toggle('active', btn.dataset.configKey === key);
        });

        const textarea = document.getElementById('configEditorTextarea');
        const saveBtn = document.getElementById('saveRawConfigBtn');
        if (!textarea) return;
        textarea.value = 'Загрузка...';
        const isReadOnlyFile = key === 'iptables_rules';
        textarea.readOnly = isReadOnlyFile;
        if (saveBtn) saveBtn.disabled = isReadOnlyFile;

        try {
            const res = await apiFetch(`/api/server/config?key=${encodeURIComponent(key)}`);
            const data = await res.json();
            textarea.value = res.ok ? data.content || '' : `# Ошибка: ${data.error || 'не удалось загрузить'}`;
        } catch (err) {
            textarea.value = '# Ошибка связи с сервером';
        }
    }

    async function loadServerConfigForm() {
        const statusMsg = document.getElementById('serverConfigStatusMsg');
        if (statusMsg) statusMsg.textContent = '';

        try {
            const res = await apiFetch(`/api/server/config?_=${Date.now()}`);
            const data = await res.json();
            if (res.ok && data.success && data.config) {
                const cfg = data.config;
                const setVal = (id, val) => {
                    const el = document.getElementById(id);
                    if (el) el.value = val !== undefined && val !== null ? String(val) : '';
                };
                setVal('cfgServerHost', cfg.server_host);
                setVal('cfgLocalIp', cfg.local_ip || '10.18.12.1');
                setVal('cfgNetmask', cfg.netmask || '255.255.255.0');
                setVal('cfgIpsecPsk', cfg.ipsec_psk);
                setVal('cfgClientPoolStart', cfg.ip_pool_start || '10.18.15.1');
                setVal('cfgClientPoolEnd', cfg.ip_pool_end || '10.18.15.254');
                setVal('cfgDns1', cfg.dns1 || '10.18.8.90');
                setVal('cfgDns2', cfg.dns2 || '1.1.1.1');
                setVal('cfgMtu', cfg.mtu || 1360);
                setVal('cfgMru', cfg.mru || 1360);
                setVal('cfgZabbixSubnet', cfg.zabbix_subnet || '10.18.8.0/22');
                setVal('cfgTcpMss', cfg.tcp_mss || 1300);
                const arpEl = document.getElementById('cfgProxyArp');
                if (arpEl) arpEl.checked = cfg.proxy_arp !== false;
            }
        } catch (err) {
            showToast('Не удалось загрузить конфигурацию сервера', 'error');
        }
    }

    async function handleServerConfigSubmit(e) {
        e.preventDefault();
        const statusMsg = document.getElementById('serverConfigStatusMsg');
        const btn = document.getElementById('saveServerConfigBtn');

        if (!window.confirm('Сохранить новую конфигурацию сервера? Службы IPsec и xl2tpd будут перезапущены.')) {
            return;
        }

        const payload = {
            server_host: document.getElementById('cfgServerHost')?.value.trim() || '',
            local_ip: document.getElementById('cfgLocalIp')?.value.trim() || '10.18.12.1',
            netmask: document.getElementById('cfgNetmask')?.value.trim() || '255.255.255.0',
            ipsec_psk: document.getElementById('cfgIpsecPsk')?.value || '',
            ip_pool_start: document.getElementById('cfgClientPoolStart')?.value.trim() || '10.18.15.1',
            ip_pool_end: document.getElementById('cfgClientPoolEnd')?.value.trim() || '10.18.15.254',
            dns1: document.getElementById('cfgDns1')?.value.trim() || '',
            dns2: document.getElementById('cfgDns2')?.value.trim() || '',
            mtu: parseInt(document.getElementById('cfgMtu')?.value || '1360', 10),
            mru: parseInt(document.getElementById('cfgMru')?.value || '1360', 10),
            proxy_arp: Boolean(document.getElementById('cfgProxyArp')?.checked),
            zabbix_subnet: document.getElementById('cfgZabbixSubnet')?.value.trim() || '10.18.8.0/22',
            tcp_mss: parseInt(document.getElementById('cfgTcpMss')?.value || '1300', 10),
        };

        if (btn) btn.disabled = true;
        if (statusMsg) {
            statusMsg.className = 'status-msg muted';
            statusMsg.textContent = 'Применение конфигурации и перезапуск служб...';
        }

        try {
            const res = await apiFetch('/api/server/config', {
                method: 'POST',
                body: JSON.stringify(payload),
            });
            const data = await res.json();
            if (res.ok && data.success) {
                if (statusMsg) {
                    statusMsg.className = 'status-msg success';
                    statusMsg.textContent = 'Конфигурация сохранена, службы обновлены';
                }
                showToast('Конфигурация сервера сохранена', 'success');
                setTimeout(() => {
                    loadServerConfigForm();
                    loadServiceStatus();
                }, 1500);
            } else if (statusMsg) {
                statusMsg.className = 'status-msg error';
                statusMsg.textContent = data.error || 'Не удалось сохранить конфигурацию';
            }
        } catch (err) {
            if (statusMsg) {
                statusMsg.className = 'status-msg error';
                statusMsg.textContent = 'Ошибка связи с сервером';
            }
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async function saveActiveConfig() {
        const ta = document.getElementById('configEditorTextarea');
        if (!ta || activeConfigKey === 'iptables_rules') return;
        if (!window.confirm(`Сохранить изменения в файле ${activeConfigKey}? Будет создана резервная копия.`)) {
            return;
        }

        try {
            const res = await apiFetch('/api/server/config', {
                method: 'POST',
                body: JSON.stringify({ key: activeConfigKey, content: ta.value }),
            });
            const data = await res.json();
            if (res.ok && data.success) {
                showToast(`Файл ${activeConfigKey} сохранен`, 'success');
            } else {
                showToast(data.error || 'Ошибка сохранения файла', 'error');
            }
        } catch (err) {
            showToast('Ошибка связи с сервером', 'error');
        }
    }

    // ==========================================================================
    // Services Status & Restart
    // ==========================================================================
    async function loadServiceStatus(silent = false) {
        try {
            const res = await apiFetch('/api/service/status');
            if (!res.ok) return;
            const data = await res.json();
            const s = data.services || {};
            const isAllOk = Boolean(s.ipsec && s.ipsec.running && s.xl2tpd && s.xl2tpd.running);

            const indicatorEl = document.getElementById('serviceIndicator');
            if (indicatorEl) {
                indicatorEl.className = isAllOk
                    ? 'service-status-badge status-active'
                    : 'service-status-badge status-loading';
                indicatorEl.textContent = isAllOk ? 'IPsec / L2TP онлайн' : 'Службы не готовы';
            }

            const plutoEl = document.getElementById('svcPlutoBadge');
            const plutoErrEl = document.getElementById('plutoErrorAlert');
            if (plutoEl && s.ipsec) {
                plutoEl.className = s.ipsec.running
                    ? 'service-status-badge status-active'
                    : 'service-status-badge status-stopped';
                plutoEl.textContent = s.ipsec.running ? 'Активен' : 'Остановлен';
            }
            if (plutoErrEl && s.ipsec) {
                if (!s.ipsec.running && s.ipsec.error) {
                    plutoErrEl.textContent = s.ipsec.error;
                    plutoErrEl.classList.remove('hidden');
                } else {
                    plutoErrEl.classList.add('hidden');
                }
            }

            const xl2tpdEl = document.getElementById('svcXl2tpdBadge');
            const xl2tpdErrEl = document.getElementById('xl2tpdErrorAlert');
            if (xl2tpdEl && s.xl2tpd) {
                xl2tpdEl.className = s.xl2tpd.running
                    ? 'service-status-badge status-active'
                    : 'service-status-badge status-stopped';
                xl2tpdEl.textContent = s.xl2tpd.running ? 'Активен' : 'Остановлен';
            }
            if (xl2tpdErrEl && s.xl2tpd) {
                if (!s.xl2tpd.running && s.xl2tpd.error) {
                    xl2tpdErrEl.textContent = s.xl2tpd.error;
                    xl2tpdErrEl.classList.remove('hidden');
                } else {
                    xl2tpdErrEl.classList.add('hidden');
                }
            }

            const iptablesEl = document.getElementById('svcIptablesBadge');
            if (iptablesEl && s.iptables) {
                iptablesEl.className = s.iptables.configured
                    ? 'service-status-badge status-active'
                    : 'service-status-badge status-stopped';
                iptablesEl.textContent = s.iptables.configured ? 'Активен' : 'Не настроен';
            }
        } catch (err) {
            if (!silent) showToast('Ошибка проверки состояния служб', 'error');
        }
    }

    async function restartServicesAction() {
        if (!window.confirm('Перезапустить службы IPsec и xl2tpd? Туннели кратковременно переподключатся.')) {
            return;
        }
        const btns = [
            document.getElementById('serviceRestartBtn'),
            document.getElementById('restartServicesCardBtn'),
        ].filter(Boolean);

        btns.forEach((b) => {
            b.disabled = true;
            b.classList.add('btn-spinning');
        });

        try {
            const res = await apiFetch('/api/service/restart', { method: 'POST' });
            const data = await res.json();
            if (res.ok && data.success) {
                showToast('Службы IPsec и xl2tpd перезапущены', 'success');
                setTimeout(loadServiceStatus, 1500);
            } else {
                showToast(data.message || data.error || 'Ошибка перезапуска служб', 'error');
            }
        } catch (err) {
            showToast('Ошибка связи с сервером', 'error');
        } finally {
            btns.forEach((b) => {
                b.disabled = false;
                b.classList.remove('btn-spinning');
            });
        }
    }

    // ==========================================================================
    // Audit Log & Users RBAC (Pure Safe DOM)
    // ==========================================================================
    async function loadAuditLogs() {
        const tbody = document.getElementById('auditTableBody');
        if (!tbody) return;

        try {
            const res = await apiFetch(`/api/audit?_=${Date.now()}`);
            const data = await res.json();
            const logs = Array.isArray(data) ? data : data.logs || [];
            renderAuditLogs(logs);
        } catch (err) {
            setEmptyTableRow(tbody, 4, 'Ошибка загрузки журнала аудита', true);
        }
    }

    function renderAuditLogs(logs) {
        const tbody = document.getElementById('auditTableBody');
        if (!tbody) return;

        if (!Array.isArray(logs) || logs.length === 0) {
            setEmptyTableRow(tbody, 4, 'Журнал пуст');
            return;
        }

        const frag = document.createDocumentFragment();
        logs.forEach((log) => {
            const tr = document.createElement('tr');

            const tdTime = document.createElement('td');
            tdTime.dataset.label = 'Время';
            tdTime.className = 'font-mono text-muted tabular-nums';
            tdTime.textContent = log.timestamp || '-';
            tr.appendChild(tdTime);

            const tdUser = document.createElement('td');
            tdUser.dataset.label = 'Пользователь';
            tdUser.style.fontWeight = '600';
            tdUser.textContent = log.username || '-';
            tr.appendChild(tdUser);

            const tdAction = document.createElement('td');
            tdAction.dataset.label = 'Действие';
            const badge = document.createElement('span');
            const actionText = String(log.action || '');
            let badgeKind = 'info';
            if (actionText.includes('FAIL') || actionText.includes('ERR')) {
                badgeKind = 'fail';
            } else if (actionText.includes('CREATE') || actionText.includes('LOGIN') || actionText.includes('UPDATE')) {
                badgeKind = 'success';
            } else if (actionText.includes('DELETE') || actionText.includes('REVOKE') || actionText.includes('LOGOUT')) {
                badgeKind = 'revoke';
            }
            badge.className = `log-action ${badgeKind}`;
            badge.textContent = actionText;
            tdAction.appendChild(badge);
            tr.appendChild(tdAction);

            const tdDetails = document.createElement('td');
            tdDetails.dataset.label = 'Детали';
            const detailsWrap = document.createElement('div');
            detailsWrap.className = 'audit-details-val';
            detailsWrap.appendChild(document.createTextNode(log.details || '-'));
            if (log.ip_address) {
                const ipSpan = document.createElement('span');
                ipSpan.className = 'audit-ip';
                ipSpan.textContent = `(${log.ip_address})`;
                detailsWrap.appendChild(ipSpan);
            }
            tdDetails.appendChild(detailsWrap);
            tr.appendChild(tdDetails);

            frag.appendChild(tr);
        });

        tbody.replaceChildren(frag);
    }

    async function loadUsersTable() {
        const tbody = document.getElementById('usersTableBody');
        if (!tbody || !IS_ADMIN) return;

        try {
            const res = await apiFetch(`/api/users?_=${Date.now()}`);
            const data = await res.json();
            const users = Array.isArray(data) ? data : data.users || [];

            if (users.length === 0) {
                setEmptyTableRow(tbody, 6, 'Пользователи не найдены');
                return;
            }

            const frag = document.createDocumentFragment();
            users.forEach((u) => {
                const tr = document.createElement('tr');

                const tdLogin = document.createElement('td');
                tdLogin.dataset.label = 'Логин';
                tdLogin.className = 'font-mono';
                tdLogin.style.fontWeight = '600';
                tdLogin.textContent = u.username || '-';
                tr.appendChild(tdLogin);

                const tdName = document.createElement('td');
                tdName.dataset.label = 'Имя';
                tdName.textContent = u.display_name || u.username || '-';
                tr.appendChild(tdName);

                const tdSource = document.createElement('td');
                tdSource.dataset.label = 'Источник';
                tdSource.className = 'text-muted';
                const isCentral = ['central', 'ca', 'ldap'].includes(String(u.auth_source || '').toLowerCase());
                tdSource.textContent = isCentral ? 'Central Auth (SSO)' : 'Локальный';
                tr.appendChild(tdSource);

                const tdRole = document.createElement('td');
                tdRole.dataset.label = 'Роль';
                const select = document.createElement('select');
                select.className = 'role-select';
                select.setAttribute('aria-label', `Роль пользователя ${u.username}`);

                const optEmp = document.createElement('option');
                optEmp.value = 'employee';
                optEmp.textContent = 'Сотрудник';
                optEmp.selected = u.role !== 'admin';

                const optAdmin = document.createElement('option');
                optAdmin.value = 'admin';
                optAdmin.textContent = 'Администратор';
                optAdmin.selected = u.role === 'admin';

                select.append(optEmp, optAdmin);
                select.addEventListener('change', () => changeUserRole(u.id, select.value));
                tdRole.appendChild(select);
                tr.appendChild(tdRole);

                const tdLast = document.createElement('td');
                tdLast.dataset.label = 'Последний вход';
                tdLast.className = 'font-mono text-muted tabular-nums';
                tdLast.textContent = u.last_login || '-';
                tr.appendChild(tdLast);

                const tdCreated = document.createElement('td');
                tdCreated.dataset.label = 'Создан';
                tdCreated.className = 'font-mono text-muted tabular-nums';
                tdCreated.textContent = u.created_at || '-';
                tr.appendChild(tdCreated);

                frag.appendChild(tr);
            });

            tbody.replaceChildren(frag);
        } catch (err) {
            setEmptyTableRow(tbody, 6, 'Ошибка загрузки пользователей', true);
        }
    }

    async function changeUserRole(userId, newRole) {
        try {
            const res = await apiFetch(`/api/users/update-role/${userId}`, {
                method: 'POST',
                body: JSON.stringify({ role: newRole }),
            });
            const data = await res.json();
            if (res.ok && data.success) {
                showToast('Роль пользователя обновлена', 'success');
                loadUsersTable();
            } else {
                showToast(data.error || 'Не удалось изменить роль', 'error');
                loadUsersTable();
            }
        } catch (err) {
            showToast('Ошибка связи с сервером', 'error');
            loadUsersTable();
        }
    }

    // ==========================================================================
    // Import & Logout
    // ==========================================================================
    async function processImportSecrets() {
        const ta = document.getElementById('importSecretsText');
        const text = ta ? ta.value : '';
        if (!text.trim()) {
            showToast('Вставьте содержимое chap-secrets для импорта', 'error');
            return;
        }
        try {
            const res = await apiFetch('/api/clients/import', {
                method: 'POST',
                body: JSON.stringify({ content: text }),
            });
            const data = await res.json();
            if (res.ok && data.success) {
                showToast(`Импорт завершен: добавлено ${data.imported}, пропущено ${data.skipped}`, 'success');
                closeModal('importModal');
                loadClients();
            } else {
                showToast(data.error || 'Ошибка импорта', 'error');
            }
        } catch (err) {
            showToast('Ошибка связи с сервером', 'error');
        }
    }

    async function handleLogout() {
        try {
            await apiFetch('/logout', { method: 'POST' });
        } finally {
            window.location.href = '/login';
        }
    }

    // ==========================================================================
    // Initialization
    // ==========================================================================
    document.addEventListener('DOMContentLoaded', () => {
        initThemeAndUI();
        loadClients();
        loadServiceStatus();
        if (IS_ADMIN) {
            fetchNextIp('inlineClientIp');
        }

        setInterval(() => {
            if (currentTab === 'clients') loadClients(true);
            loadServiceStatus(true);
        }, 8000);
    });
})();
