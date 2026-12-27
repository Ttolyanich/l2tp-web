import ipaddress
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import threading
import time

logger = logging.getLogger(__name__)

USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}$")
INTERFACE_RE = re.compile(r"^ppp[0-9]{1,4}$")
HOSTNAME_RE = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
)

RESERVED_USERNAMES = {"root", "admin", "default", "server", "*"}
FORBIDDEN_SECRET_CHARS = ("\r", "\n", "\x00", '"', " ", "\t", "\\")
ALLOWED_DEVICE_TYPES = {"synology", "mikrotik", "generic"}


def validate_username(raw_username):
    """Strict L2TP/PPP username validator preventing chap-secrets and CLI flag injection."""
    if not isinstance(raw_username, str):
        return None, "Логин должен быть строкой"
    if any(ch in raw_username for ch in ("\r", "\n", "\x00", "\t", " ", '"', "'", "*", "#")):
        return None, "Логин содержит недопустимые символы"
    username = raw_username.strip()
    if not username or not USERNAME_RE.match(username):
        return (
            None,
            "Логин должен начинаться с буквы или цифры и содержать от 3 до 32 символов (латиница, цифры, '_', '.', '-')",
        )
    if username.lower() in RESERVED_USERNAMES:
        return None, f"Имя «{username}» зарезервировано системой"
    return username, None


def validate_password(raw_password):
    """Strict password validator safe for chap-secrets."""
    if not isinstance(raw_password, str):
        return None, "Пароль должен быть строкой"
    if len(raw_password) < 8:
        return None, "Пароль должен содержать не менее 8 символов"
    if len(raw_password) > 128:
        return None, "Пароль не должен превышать 128 символов"
    if any(ch in raw_password for ch in FORBIDDEN_SECRET_CHARS):
        return None, "Пароль не может содержать пробелы, табуляцию, кавычки, обратный слеш или переносы строк"
    return raw_password, None


def validate_psk(raw_psk):
    """Strict IPsec Pre-Shared Key validator safe for l2tp.secrets."""
    if not isinstance(raw_psk, str):
        return None, "Общий ключ IPsec PSK должен быть строкой"
    if len(raw_psk) < 16:
        return None, "Общий ключ IPsec PSK должен содержать не менее 16 символов"
    if len(raw_psk) > 128:
        return None, "Общий ключ IPsec PSK не должен превышать 128 символов"
    if any(ch in raw_psk for ch in FORBIDDEN_SECRET_CHARS):
        return None, "Общий ключ IPsec PSK не может содержать пробелы, табуляцию, кавычки, обратный слеш или переносы строк"
    return raw_psk, None


def validate_interface_name(ifname):
    """Validates a PPP network interface name (ppp0..ppp9999)."""
    if not isinstance(ifname, str) or not INTERFACE_RE.match(ifname):
        return None, "Недопустимое имя PPP-интерфейса"
    return ifname, None


def validate_pid(pid):
    """Validates a process ID strictly (positive integer > 1)."""
    if isinstance(pid, bool):
        return None, "Недопустимый PID"
    if isinstance(pid, int):
        pid_str = str(pid)
    elif isinstance(pid, str):
        pid_str = pid
    else:
        return None, "Недопустимый PID"

    if not pid_str.isdigit():
        return None, "PID должен быть положительным целым числом"
    pid_int = int(pid_str)
    if pid_int <= 1:
        return None, "PID должен быть больше 1"
    return pid_int, None


def is_pppd_process(pid):
    """Fail-closed verification via /proc/<pid>/comm that a PID belongs to pppd."""
    pid_int, err = validate_pid(pid)
    if err is not None:
        return False
    comm_path = f"/proc/{pid_int}/comm"
    try:
        with open(comm_path, "r", encoding="utf-8", errors="ignore") as f:
            comm = f.read().strip()
        return comm == "pppd"
    except OSError:
        return False


def validate_static_ip(
    ip_str,
    pool_start="10.18.15.1",
    pool_end="10.18.15.254",
    local_ip="10.18.12.1",
    netmask="255.255.255.0",
):
    """Validates a static IPv4 client address against the configured L2TP pool and reserved addresses."""
    if not isinstance(ip_str, str):
        return None, "IP-адрес должен быть строкой"
    raw = ip_str.strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00", " ", "\t")):
        return None, "Некорректный формат IPv4-адреса"
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError:
        return None, "Некорректный IPv4-адрес"

    if (
        addr.is_loopback
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
        or addr.is_link_local
        or str(addr) == "255.255.255.255"
    ):
        return None, "Зарезервированный или служебный IP-адрес запрещен"

    if local_ip:
        try:
            if addr == ipaddress.IPv4Address(str(local_ip).strip()):
                return None, "IP-адрес совпадает с локальным адресом шлюза сервера"
        except ValueError:
            pass

    try:
        start_addr = ipaddress.IPv4Address(str(pool_start).strip())
        end_addr = ipaddress.IPv4Address(str(pool_end).strip())
    except ValueError:
        return None, "Пул IP-адресов сервера настроен некорректно"

    if int(addr) < int(start_addr) or int(addr) > int(end_addr):
        return None, f"IP-адрес должен принадлежать пулу L2TP ({start_addr} - {end_addr})"

    if netmask:
        try:
            net = ipaddress.IPv4Network(f"{start_addr}/{str(netmask).strip()}", strict=False)
            if net.prefixlen <= 30 and (addr == net.network_address or addr == net.broadcast_address):
                return None, "Сетевой и широковещательный адреса запрещены"
        except ValueError:
            pass

    return str(addr), None


def validate_server_host(host):
    """Validates an external IPv4/IPv6 address or DNS hostname."""
    if not isinstance(host, str):
        return None, "Адрес сервера должен быть строкой"
    clean = host.strip()
    if not clean:
        return "", None
    if len(clean) > 253 or any(ch in clean for ch in ("\r", "\n", "\x00", " ", "\t", '"', "'", ";", "#")):
        return None, "Адрес сервера содержит недопустимые символы"
    try:
        ipaddress.ip_address(clean)
        return clean, None
    except ValueError:
        pass
    if not HOSTNAME_RE.match(clean):
        return None, "Адрес сервера должен быть корректным IP-адресом или доменным именем"
    return clean, None


def validate_description(raw_desc, max_len=200):
    """Validates single-line client description."""
    if raw_desc is None:
        return "", None
    if not isinstance(raw_desc, str):
        return None, "Описание должно быть строкой"
    if any(ch in raw_desc for ch in ("\r", "\n", "\x00")):
        return None, "Описание не может содержать переносы строк"
    clean = raw_desc.strip()
    if len(clean) > max_len:
        return None, f"Описание не должно превышать {max_len} символов"
    return clean, None


def _atomic_write(path, content, mode=0o600):
    """Atomically writes text to a file via a temp file + chmod + os.replace."""
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        try:
            os.chmod(tmp_path, mode)
        except OSError:
            pass
        os.replace(tmp_path, path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        raise


class L2TPManager:
    def __init__(self, data_dir="/app/data", ppp_dir="/etc/ppp", xl2tpd_dir="/etc/xl2tpd", ipsec_dir="/etc"):
        self.data_dir = data_dir
        self.ppp_dir = ppp_dir
        self.xl2tpd_dir = xl2tpd_dir
        self.ipsec_dir = ipsec_dir
        self._config_lock = threading.Lock()

        self.chap_secrets_path = os.getenv("CHAP_SECRETS_PATH", os.path.join(self.ppp_dir, "chap-secrets"))
        self.ipsec_conf_path = os.getenv("IPSEC_CONF_PATH", os.path.join(self.ipsec_dir, "ipsec.conf"))
        self.ipsec_secrets_path = os.getenv("IPSEC_SECRETS_PATH", os.path.join(self.ipsec_dir, "ipsec.secrets"))
        self.l2tp_secrets_path = os.getenv("L2TP_SECRETS_PATH", os.path.join(self.ipsec_dir, "ipsec.d", "l2tp.secrets"))
        self.xl2tpd_conf_path = os.getenv("XL2TPD_CONF_PATH", os.path.join(self.xl2tpd_dir, "xl2tpd.conf"))
        self.options_xl2tpd_path = os.getenv("OPTIONS_XL2TPD_PATH", os.path.join(self.ppp_dir, "options.xl2tpd"))
        self.iptables_rules_path = os.getenv("IPTABLES_RULES_PATH", os.path.join(self.data_dir, "iptables_rules"))

    def get_service_statuses(self):
        """Check status of Pluto (Libreswan/IPsec), xl2tpd, and iptables."""
        status = {
            "ipsec": {"running": False, "pid": None, "name": "Libreswan IPsec (Pluto)", "error": None},
            "xl2tpd": {"running": False, "pid": None, "name": "Layer 2 Tunnelling Protocol (xl2tpd)", "error": None},
            "iptables": {"configured": False, "name": "NAT / MSS Clamping Firewall"},
        }

        # Check Pluto (Libreswan)
        try:
            out = subprocess.check_output(["pgrep", "-x", "pluto"], text=True, stderr=subprocess.DEVNULL, timeout=3).strip()
            pids = out.split()
            if pids and pids[0].isdigit():
                status["ipsec"]["running"] = True
                status["ipsec"]["pid"] = int(pids[0])
        except Exception:
            if os.path.exists("/run/pluto/pluto.ctl") or os.path.exists("/var/run/pluto/pluto.ctl"):
                status["ipsec"]["running"] = True

        if not status["ipsec"]["running"]:
            status["ipsec"]["error"] = "Процесс Pluto остановлен"

        # Check xl2tpd
        try:
            out = subprocess.check_output(["pgrep", "-x", "xl2tpd"], text=True, stderr=subprocess.DEVNULL, timeout=3).strip()
            pids = out.split()
            if pids and pids[0].isdigit():
                status["xl2tpd"]["running"] = True
                status["xl2tpd"]["pid"] = int(pids[0])
        except Exception:
            if os.path.exists("/var/run/xl2tpd/l2tp-control"):
                status["xl2tpd"]["running"] = True

        if not status["xl2tpd"]["running"]:
            status["xl2tpd"]["error"] = "Служба xl2tpd остановлена"

        # Check iptables forward/mss rule presence
        try:
            ipt = subprocess.check_output(
                ["iptables", "-t", "nat", "-L", "-n"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            if "MASQUERADE" in ipt:
                status["iptables"]["configured"] = True
        except Exception:
            pass

        return status

    def get_active_sessions(self):
        """
        Parses active ppp* network interfaces, finds peer IP addresses,
        and returns a dict: {peer_ip: {interface, peer_ip, rx_bytes, tx_bytes, connected}}.
        """
        sessions = {}
        try:
            out = subprocess.check_output(
                ["ip", "-o", "-4", "addr", "show"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) < 4:
                    continue
                ifname = parts[1].rstrip(":")
                valid_if, _ = validate_interface_name(ifname)
                if not valid_if:
                    continue
                peer_ip = None
                if "peer" in parts:
                    idx = parts.index("peer")
                    if idx + 1 < len(parts):
                        candidate = parts[idx + 1].split("/")[0]
                        try:
                            peer_ip = str(ipaddress.IPv4Address(candidate))
                        except ValueError:
                            peer_ip = None

                if peer_ip:
                    rx, tx = self._get_interface_stats(valid_if)
                    sessions[peer_ip] = {
                        "interface": valid_if,
                        "peer_ip": peer_ip,
                        "rx_bytes": rx,
                        "tx_bytes": tx,
                        "connected": True,
                    }
        except Exception:
            pass

        return sessions

    def _get_interface_stats(self, ifname):
        """Read RX and TX bytes for a validated pppN interface."""
        valid_if, err = validate_interface_name(ifname)
        if err:
            return 0, 0
        rx_path = f"/sys/class/net/{valid_if}/statistics/rx_bytes"
        tx_path = f"/sys/class/net/{valid_if}/statistics/tx_bytes"
        try:
            if os.path.exists(rx_path) and os.path.exists(tx_path):
                with open(rx_path, "r", encoding="utf-8") as f:
                    rx = int(f.read().strip())
                with open(tx_path, "r", encoding="utf-8") as f:
                    tx = int(f.read().strip())
                return rx, tx
        except Exception:
            pass
        return 0, 0

    def sync_chap_secrets(self, clients):
        """
        Atomically writes chap-secrets from a list of client dicts with strict validation
        to prevent line, quote, or wildcard injection.
        """
        lines = [
            "# Secrets for authentication using CHAP",
            "# Auto-generated by l2tp-web",
            "# client\tserver\tsecret\t\tIP addresses",
            "",
        ]

        for c in clients:
            if not c.get("enabled", True):
                continue

            user, u_err = validate_username(str(c.get("username", "")))
            if u_err or not user:
                logger.warning("Skipping invalid client username during chap-secrets sync")
                continue

            secret, p_err = validate_password(str(c.get("password", "")))
            if p_err or not secret:
                logger.warning("Skipping client %s with invalid password format during chap-secrets sync", user)
                continue

            raw_ip = str(c.get("assigned_ip", "")).strip()
            try:
                clean_ip = str(ipaddress.IPv4Address(raw_ip))
            except ValueError:
                logger.warning("Skipping client %s with invalid IP during chap-secrets sync", user)
                continue

            raw_desc = str(c.get("description") or "").replace("\r", " ").replace("\n", " ").replace("\x00", "").strip()
            if raw_desc:
                lines.append(f"# {raw_desc[:200]}")

            lines.append(f'{user}\t*\t"{secret}"\t{clean_ip}')

        content = "\n".join(lines) + "\n"
        with self._config_lock:
            _atomic_write(self.chap_secrets_path, content, mode=0o600)
        return True

    def terminate_pppd_pid(self, pid):
        """Terminates a validated pppd PID using fail-closed /proc/<pid>/comm check."""
        pid_int, err = validate_pid(pid)
        if err:
            return False, err
        if not is_pppd_process(pid_int):
            return False, "Процесс не является pppd или не найден"
        try:
            os.kill(pid_int, signal.SIGHUP)
            return True, None
        except OSError:
            logger.exception("Failed to send SIGHUP to pppd pid %s", pid_int)
            return False, "Не удалось завершить процесс pppd"

    def disconnect_interface(self, ifname):
        """Disconnects a validated pppN interface safely."""
        valid_if, err = validate_interface_name(ifname)
        if err:
            return False, err

        terminated = False
        # Find pppd processes and strictly verify each PID via /proc/<pid>/comm (fail-closed)
        try:
            out = subprocess.check_output(
                ["pgrep", "-x", "pppd"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
            ).strip()
            for raw_pid in out.split():
                pid_int, pid_err = validate_pid(raw_pid)
                if pid_err or not is_pppd_process(pid_int):
                    continue
                cmdline_path = f"/proc/{pid_int}/cmdline"
                try:
                    with open(cmdline_path, "rb") as f:
                        cmdline = f.read().decode("utf-8", errors="ignore").replace("\x00", " ")
                except OSError:
                    continue
                if re.search(rf"\b{re.escape(valid_if)}\b", cmdline):
                    ok, _ = self.terminate_pppd_pid(pid_int)
                    if ok:
                        terminated = True
        except Exception:
            pass

        if not terminated:
            try:
                res = subprocess.run(
                    ["ip", "link", "set", "dev", valid_if, "down"],
                    check=False,
                    capture_output=True,
                    timeout=5,
                )
                terminated = res.returncode == 0
            except Exception:
                logger.exception("Failed to bring down interface %s", valid_if)

        return terminated, None

    def disconnect_peer(self, peer_ip):
        """Disconnects an active PPP session by validated peer IPv4 address."""
        try:
            clean_ip = str(ipaddress.IPv4Address(str(peer_ip).strip()))
        except ValueError:
            return False

        active = self.get_active_sessions()
        if clean_ip in active:
            ifname = active[clean_ip].get("interface", "")
            ok, _ = self.disconnect_interface(ifname)
            return ok
        return False

    def get_next_available_ip(self, allocated_ips, pool_start="10.18.15.1", pool_end="10.18.15.254", local_ip="10.18.12.1"):
        """Calculates the lowest unallocated valid IP in the defined pool."""
        try:
            start_int = int(ipaddress.IPv4Address(pool_start))
            end_int = int(ipaddress.IPv4Address(pool_end))
            allocated_set = {str(ip).strip() for ip in allocated_ips if ip}
            if local_ip:
                allocated_set.add(str(local_ip).strip())

            for ip_int in range(start_int, end_int + 1):
                cand = str(ipaddress.IPv4Address(ip_int))
                if cand not in allocated_set:
                    return cand
        except Exception:
            pass
        return ""

    def read_config_file(self, config_key):
        """Reads an allowed server configuration file."""
        key_map = {
            "ipsec.conf": self.ipsec_conf_path,
            "l2tp.secrets": self.l2tp_secrets_path,
            "xl2tpd.conf": self.xl2tpd_conf_path,
            "options.xl2tpd": self.options_xl2tpd_path,
            "iptables_rules": self.iptables_rules_path,
        }
        path = key_map.get(config_key)
        if not path or not os.path.exists(path):
            return ""
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except Exception:
            logger.exception("Error reading config file %s", config_key)
            return ""

    def save_config_file(self, config_key, content):
        """Atomically saves an allowed server configuration file and creates a backup."""
        key_map = {
            "ipsec.conf": (self.ipsec_conf_path, 0o644),
            "l2tp.secrets": (self.l2tp_secrets_path, 0o600),
            "xl2tpd.conf": (self.xl2tpd_conf_path, 0o644),
            "options.xl2tpd": (self.options_xl2tpd_path, 0o644),
        }
        entry = key_map.get(config_key)
        if not entry:
            return False, "Недопустимый файл конфигурации"
        if not isinstance(content, str) or "\x00" in content:
            return False, "Некорректное содержимое файла конфигурации"

        path, mode = entry
        try:
            with self._config_lock:
                parent = os.path.dirname(path)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                if os.path.exists(path):
                    bak_path = path + f".bak.{int(time.time())}"
                    shutil.copy2(path, bak_path)
                    try:
                        os.chmod(bak_path, mode)
                    except OSError:
                        pass
                _atomic_write(path, content, mode=mode)
            return True, "Конфигурация успешно обновлена"
        except Exception:
            logger.exception("Failed saving config file %s", config_key)
            return False, "Не удалось сохранить файл конфигурации"

    def get_ipsec_psk(self):
        """Extracts the current IPsec Pre-Shared Key (PSK) without hardcoded secrets."""
        paths_to_check = [
            self.l2tp_secrets_path,
            os.path.join(self.data_dir, "l2tp.secrets"),
            os.path.join(self.ipsec_dir, "ipsec.d", "l2tp.secrets"),
        ]
        for p in paths_to_check:
            if p and os.path.exists(p):
                try:
                    with open(p, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            stripped = line.strip()
                            if not stripped or stripped.startswith("#"):
                                continue
                            if "PSK" in stripped:
                                parts = stripped.split("PSK", 1)
                                if len(parts) > 1:
                                    psk = parts[1].strip().strip('"').strip("'")
                                    if psk:
                                        return psk
                except Exception:
                    pass
        return os.getenv("L2TP_IPSEC_PSK", "")

    def apply_structured_config(self, new_cfg, app_config, config_path):
        """
        Validates, saves config parameters into app_config and config.json,
        and atomically regenerates Libreswan, xl2tpd, options.xl2tpd, and iptables rules.
        """
        if not isinstance(new_cfg, dict):
            return False, "Некорректный формат конфигурации"

        raw_host = new_cfg.get("server_host", "")
        server_host, host_err = validate_server_host(raw_host if raw_host is not None else "")
        if host_err:
            return False, host_err

        ipsec_psk, psk_err = validate_psk(new_cfg.get("ipsec_psk", ""))
        if psk_err:
            return False, psk_err

        for field_key in ("local_ip", "ip_pool_start", "ip_pool_end", "netmask", "zabbix_subnet"):
            val = new_cfg.get(field_key)
            if val is not None and not isinstance(val, str):
                return False, f"Параметр {field_key} должен быть строкой"

        local_ip_raw = (new_cfg.get("local_ip") or "10.18.12.1").strip()
        ip_pool_start_raw = (new_cfg.get("ip_pool_start") or "10.18.15.1").strip()
        ip_pool_end_raw = (new_cfg.get("ip_pool_end") or "10.18.15.254").strip()
        netmask_raw = (new_cfg.get("netmask") or "255.255.255.0").strip()
        dns1_raw = new_cfg.get("dns1", "10.18.8.90")
        dns2_raw = new_cfg.get("dns2", "1.1.1.1")
        zabbix_subnet_raw = (new_cfg.get("zabbix_subnet") or "10.18.8.0/22").strip()

        if (dns1_raw is not None and not isinstance(dns1_raw, str)) or (
            dns2_raw is not None and not isinstance(dns2_raw, str)
        ):
            return False, "DNS-серверы должны быть строками"

        try:
            local_addr = ipaddress.IPv4Address(local_ip_raw)
            start_addr = ipaddress.IPv4Address(ip_pool_start_raw)
            end_addr = ipaddress.IPv4Address(ip_pool_end_raw)
            netmask_addr = ipaddress.IPv4Address(netmask_raw)
            zabbix_net = ipaddress.IPv4Network(zabbix_subnet_raw, strict=False)
        except ValueError:
            return False, "Ошибка валидации IP-адресов или подсети"

        if int(start_addr) > int(end_addr):
            return False, "Начальный IP пула не может быть больше конечного"
        if int(start_addr) <= int(local_addr) <= int(end_addr):
            return False, "Локальный IP шлюза не должен входить в пул клиентских адресов"

        dns1 = ""
        if dns1_raw and dns1_raw.strip():
            try:
                dns1 = str(ipaddress.IPv4Address(dns1_raw.strip()))
            except ValueError:
                return False, "Некорректный IP-адрес DNS 1"

        dns2 = ""
        if dns2_raw and dns2_raw.strip():
            try:
                dns2 = str(ipaddress.IPv4Address(dns2_raw.strip()))
            except ValueError:
                return False, "Некорректный IP-адрес DNS 2"

        try:
            mtu = int(new_cfg.get("mtu", 1360))
            if not (576 <= mtu <= 1500):
                return False, "MTU должен быть в диапазоне 576..1500"
        except (ValueError, TypeError):
            return False, "Некорректное значение MTU"

        try:
            mru = int(new_cfg.get("mru", 1360))
            if not (576 <= mru <= 1500):
                return False, "MRU должен быть в диапазоне 576..1500"
        except (ValueError, TypeError):
            return False, "Некорректное значение MRU"

        try:
            tcp_mss = int(new_cfg.get("tcp_mss", 1300))
            if not (500 <= tcp_mss <= 1460):
                return False, "TCP MSS должен быть в диапазоне 500..1460"
        except (ValueError, TypeError):
            return False, "Некорректное значение TCP MSS"

        proxy_arp = bool(new_cfg.get("proxy_arp", True))

        local_ip = str(local_addr)
        ip_pool_start = str(start_addr)
        ip_pool_end = str(end_addr)
        netmask = str(netmask_addr)
        zabbix_subnet = str(zabbix_net)

        with self._config_lock:
            app_config["server_host"] = server_host
            if server_host:
                app_config["public_ip"] = server_host
            app_config["ipsec_psk"] = ipsec_psk
            app_config["local_ip"] = local_ip
            app_config["local_tunnel_ip"] = local_ip
            app_config["ip_pool_start"] = ip_pool_start
            app_config["ip_pool_end"] = ip_pool_end
            app_config["netmask"] = netmask
            app_config["dns1"] = dns1
            app_config["dns2"] = dns2
            app_config["mtu"] = mtu
            app_config["mru"] = mru
            app_config["zabbix_subnet"] = zabbix_subnet
            app_config["tcp_mss"] = tcp_mss
            app_config["proxy_arp"] = proxy_arp

            try:
                _atomic_write(config_path, json.dumps(app_config, indent=4, ensure_ascii=False), mode=0o600)
            except Exception:
                logger.exception("Failed persisting config.json")

            # 1. l2tp.secrets (0600)
            psk_content = f'%any %any: PSK "{ipsec_psk}"\n'
            _atomic_write(self.l2tp_secrets_path, psk_content, mode=0o600)

            # 2. xl2tpd.conf
            xl2tpd_content = (
                "[global]\n"
                "port = 1701\n"
                "access control = no\n\n"
                "[lns default]\n"
                f"ip range = {ip_pool_start}-{ip_pool_end}\n"
                "assign ip = no\n"
                f"local ip = {local_ip}\n"
                "refuse chap = yes\n"
                "refuse pap = yes\n"
                "require authentication = yes\n"
                "name = l2tpd\n"
                "pppoptfile = /etc/ppp/options.xl2tpd\n"
                "length bit = yes\n"
            )
            _atomic_write(self.xl2tpd_conf_path, xl2tpd_content, mode=0o644)

            # 3. options.xl2tpd (no legacy serial options like crtscts)
            proxyarp_line = "proxyarp\n" if proxy_arp else ""
            dns1_line = f"ms-dns {dns1}\n" if dns1 else ""
            dns2_line = f"ms-dns {dns2}\n" if dns2 else ""
            options_content = (
                "ipcp-accept-local\n"
                "ipcp-accept-remote\n"
                f"{dns1_line}"
                f"{dns2_line}"
                "noccp\n"
                "auth\n"
                "idle 1800\n"
                f"mtu {mtu}\n"
                f"mru {mru}\n"
                "nodefaultroute\n"
                "debug\n"
                "lcp-echo-interval 5\n"
                "lcp-echo-failure 10\n"
                "lcp-echo-adaptive\n"
                f"{proxyarp_line}"
                "connect-delay 5000\n"
                "refuse-pap\n"
                "refuse-chap\n"
                "refuse-mschap\n"
                "require-mschap-v2\n"
                "name l2tpd\n"
            )
            _atomic_write(self.options_xl2tpd_path, options_content, mode=0o644)

            # 4. Write iptables rules summary and apply via direct argv calls (no bash eval)
            tunnel_net = "10.18.12.0/22"
            iptables_content = (
                "#!/bin/bash\n"
                "echo 1 > /proc/sys/net/ipv4/ip_forward\n"
                f"iptables -t nat -C POSTROUTING -s {zabbix_subnet} -d {tunnel_net} -j MASQUERADE 2>/dev/null || "
                f"iptables -t nat -A POSTROUTING -s {zabbix_subnet} -d {tunnel_net} -j MASQUERADE\n"
                f"iptables -t filter -C FORWARD -i ppp+ -p tcp -m tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1301:65535 -j TCPMSS --set-mss {tcp_mss} 2>/dev/null || "
                f"iptables -t filter -A FORWARD -i ppp+ -p tcp -m tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1301:65535 -j TCPMSS --set-mss {tcp_mss}\n"
                f"iptables -t filter -C FORWARD -o ppp+ -p tcp -m tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1301:65535 -j TCPMSS --set-mss {tcp_mss} 2>/dev/null || "
                f"iptables -t filter -A FORWARD -o ppp+ -p tcp -m tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1301:65535 -j TCPMSS --set-mss {tcp_mss}\n"
            )
            _atomic_write(self.iptables_rules_path, iptables_content, mode=0o600)
            self._apply_iptables_rules(zabbix_subnet, tunnel_net, tcp_mss)

        self.restart_services()
        return True, None

    def _apply_iptables_rules(self, zabbix_subnet, tunnel_net, tcp_mss):
        """Applies NAT and TCPMSS iptables rules directly via argv lists without shell execution."""
        rules = [
            (["iptables", "-t", "nat", "-C", "POSTROUTING", "-s", zabbix_subnet, "-d", tunnel_net, "-j", "MASQUERADE"],
             ["iptables", "-t", "nat", "-A", "POSTROUTING", "-s", zabbix_subnet, "-d", tunnel_net, "-j", "MASQUERADE"]),
            (["iptables", "-t", "filter", "-C", "FORWARD", "-i", "ppp+", "-p", "tcp", "-m", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "tcpmss", "--mss", "1301:65535", "-j", "TCPMSS", "--set-mss", str(tcp_mss)],
             ["iptables", "-t", "filter", "-A", "FORWARD", "-i", "ppp+", "-p", "tcp", "-m", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "tcpmss", "--mss", "1301:65535", "-j", "TCPMSS", "--set-mss", str(tcp_mss)]),
            (["iptables", "-t", "filter", "-C", "FORWARD", "-o", "ppp+", "-p", "tcp", "-m", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "tcpmss", "--mss", "1301:65535", "-j", "TCPMSS", "--set-mss", str(tcp_mss)],
             ["iptables", "-t", "filter", "-A", "FORWARD", "-o", "ppp+", "-p", "tcp", "-m", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "tcpmss", "--mss", "1301:65535", "-j", "TCPMSS", "--set-mss", str(tcp_mss)]),
        ]
        for check_cmd, add_cmd in rules:
            try:
                res = subprocess.run(check_cmd, capture_output=True, timeout=5, check=False)
                if res.returncode != 0:
                    subprocess.run(add_cmd, capture_output=True, timeout=5, check=False)
            except Exception:
                pass

    def restart_services(self):
        """Triggers synchronized service restart for Libreswan and xl2tpd."""
        with self._config_lock:
            try:
                res = subprocess.run(
                    ["supervisorctl", "restart", "pluto", "xl2tpd"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if res.returncode == 0:
                    return True, "Службы IPsec и xl2tpd успешно перезапущены"
                logger.warning("supervisorctl restart failed: %s", res.stderr or res.stdout)
            except Exception:
                logger.debug("supervisorctl unavailable, trying systemctl fallback")

            try:
                res = subprocess.run(
                    ["systemctl", "restart", "ipsec", "xl2tpd"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if res.returncode == 0:
                    return True, "Службы IPsec и xl2tpd успешно перезапущены"
                logger.warning("systemctl restart failed: %s", res.stderr or res.stdout)
            except Exception:
                logger.debug("systemctl unavailable")

            return False, "Не удалось перезапустить службы L2TP/IPsec"
