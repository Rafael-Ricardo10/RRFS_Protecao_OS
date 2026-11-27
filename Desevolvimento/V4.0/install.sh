#!/usr/bin/env bash
# ============================================================
# RRFS Proteção OS - Instalador / Desinstalador
# Compatível: Debian 11/12/13 e derivados (Desktop/Notebook)
#
# - Antes de mexer em QUALQUER coisa, guarda um snapshot do estado
#   original em /var/lib/rrfs-backup.
# - A desinstalação RESTAURA o sistema a esse estado: fstab, RAM disk,
#   UFW, ClamAV, AppArmor, GRUB, DNS, serviços e (opcional) pacotes.
# - O painel web escuta SOMENTE em 127.0.0.1 (nenhuma porta aberta).
# ============================================================

set -euo pipefail

# ── Cores ────────────────────────────────────────────────────
R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'
B='\033[0;34m'; C='\033[0;36m'; W='\033[1;37m'; N='\033[0m'

# ── Configurações ────────────────────────────────────────────
INSTALL_DIR="/opt/rrfs-protecao"
SERVICE_NAME="rrfs-protecao"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
VENV_DIR="${INSTALL_DIR}/venv"
DADOS_DIR="${INSTALL_DIR}/dados"
LOG_FILE="/var/log/rrfs_install.log"
PORTA=2562
SNAP="/var/lib/rrfs-backup"          # snapshot do estado original

# Pacotes que o RRFS precisa (host enxuto: sem compiladores/headers)
PKGS_RRFS=(
    python3 python3-pip python3-venv
    clamav clamav-daemon clamav-freshclam clamav-base
    apparmor apparmor-utils apparmor-profiles
    ufw iptables
    flatpak
    e2fsprogs util-linux
    curl iproute2 lsof procps dnsutils
    libnotify-bin
)

# Módulos que o main.py importa
MODULOS_OBRIGATORIOS=(
    utils antivirus selinux_manager firewall atualizacoes dns_manager
    sistema_lock flatpak_manager monitor_rede autonomo notificacoes
    logs_manager servicos_manager ramdisk_manager
)

# Locais de configuração que o RRFS pode alterar (snapshot/restauração)
ARQS_SNAP=(
    /etc/fstab /etc/default/grub /etc/default/ufw /etc/resolv.conf
)
DIRS_SNAP=(
    /etc/ufw /etc/clamav /etc/apparmor.d/local
    /etc/NetworkManager/conf.d /etc/systemd/resolved.conf.d
)
SERVICOS_SNAP=(ufw clamav-daemon clamav-freshclam fstrim.timer)

# ── Banner ───────────────────────────────────────────────────
banner() {
    clear
    echo -e "${C}"
    echo "  ██████╗ ██████╗ ███████╗███████╗"
    echo "  ██╔══██╗██╔══██╗██╔════╝██╔════╝"
    echo "  ██████╔╝██████╔╝█████╗  ███████╗"
    echo "  ██╔══██╗██╔══██╗██╔══╝  ╚════██║"
    echo "  ██║  ██║██║  ██║██║     ███████║"
    echo "  ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚══════╝"
    echo -e "${W}      Proteção OS - Desktop/Notebook${N}"
    echo -e "${B}  ════════════════════════════════════${N}"
    echo ""
}

log() {
    local nivel="$1" msg="$2" ts
    ts=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[$ts] [$nivel] $msg" >> "$LOG_FILE" 2>/dev/null || true
    case "$nivel" in
        INFO)  echo -e "  ${G}[✓]${N} $msg" ;;
        WARN)  echo -e "  ${Y}[!]${N} $msg" ;;
        ERROR) echo -e "  ${R}[✗]${N} $msg" ;;
        STEP)  echo -e "\n  ${C}[→]${N} ${W}$msg${N}" ;;
    esac
}

verificar_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "\n  ${R}[✗] Execute como root: sudo bash install.sh${N}\n"
        exit 1
    fi
}

verificar_debian() {
    if [[ ! -f /etc/debian_version ]]; then
        log "ERROR" "Sistema não é Debian ou derivado"
        exit 1
    fi
    log "INFO" "Debian detectado: $(cat /etc/debian_version)"
}

verificar_python() {
    local py_bin=""
    for py in python3.13 python3.12 python3.11 python3.10 python3.9 python3; do
        if command -v "$py" &>/dev/null; then py_bin="$py"; break; fi
    done
    if [[ -z "$py_bin" ]]; then
        log "WARN" "Python3 não encontrado, instalando..."
        apt-get update -qq >> "$LOG_FILE" 2>&1 || true
        apt-get install -y python3 python3-pip python3-venv >> "$LOG_FILE" 2>&1
        py_bin="python3"
    fi
    PYTHON_BIN=$(command -v "$py_bin")
    log "INFO" "Python: $PYTHON_BIN ($($PYTHON_BIN --version 2>&1 | awk '{print $2}'))"
}

detectar_instalacao() {
    [[ -f "${SERVICE_FILE}" ]] || [[ -f "${INSTALL_DIR}/main.py" ]]
}

verificar_fontes() {
    local SRC_DIR faltando=() m
    SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    [[ -f "${SRC_DIR}/main.py" ]] || faltando+=("main.py")
    for m in "${MODULOS_OBRIGATORIOS[@]}"; do
        [[ -f "${SRC_DIR}/modulos/${m}.py" ]] || faltando+=("modulos/${m}.py")
    done
    [[ -d "${SRC_DIR}/templates" ]] || faltando+=("templates/")
    [[ -f "${SRC_DIR}/requirements.txt" ]] || faltando+=("requirements.txt")
    if [[ ${#faltando[@]} -gt 0 ]]; then
        log "ERROR" "Arquivos ausentes ao lado do install.sh: ${faltando[*]}"
        log "ERROR" "Pasta verificada: ${SRC_DIR}"
        log "ERROR" "Copie os arquivos que faltam do seu projeto original para essa pasta"
        exit 1
    fi
}

# ── Destravar (chattr -i) ────────────────────────────────────
destravar_sistema() {
    log "STEP" "Destravando sistema (chattr -i)..."
    local d f
    for d in /bin /sbin /usr/bin /usr/sbin /usr/lib /usr/lib32 /usr/lib64 \
             /usr/libx32 /usr/share /usr/include /lib /lib32 /lib64 \
             /libx32 /opt "${INSTALL_DIR}"; do
        if [[ -e "$d" ]]; then
            chattr -R -i "$d" 2>/dev/null || true
            chattr -i "$d" 2>/dev/null || true
        fi
    done
    for f in /etc/resolv.conf /etc/passwd /etc/shadow /etc/group \
             /etc/sudoers /etc/fstab /etc/hosts /etc/hostname; do
        chattr -i "$f" 2>/dev/null || true
    done
    log "INFO" "Sistema destravado"
}

# ════════════════════════════════════════════════════════════
# SNAPSHOT DO ESTADO ORIGINAL (uma única vez, antes de tudo)
# ════════════════════════════════════════════════════════════

snapshot_original() {
    if [[ -f "${SNAP}/.completo" ]]; then
        log "INFO" "Snapshot original já existe (${SNAP})"
        return 0
    fi
    log "STEP" "Salvando o estado ORIGINAL do sistema (para a desinstalação)..."
    rm -rf "${SNAP}"; mkdir -p "${SNAP}"; chmod 700 "${SNAP}"

    dpkg-query -W -f='${Package}\n' 2>/dev/null | sort > "${SNAP}/pacotes_antes.txt"

    local existentes=() i s
    : > "${SNAP}/dirs_antes.txt"
    : > "${SNAP}/arquivos_antes.txt"
    for i in "${ARQS_SNAP[@]}"; do
        if [[ -e "$i" || -L "$i" ]]; then existentes+=("${i#/}"); fi
    done
    for i in "${DIRS_SNAP[@]}"; do
        if [[ -d "$i" ]]; then
            existentes+=("${i#/}")
            echo "$i" >> "${SNAP}/dirs_antes.txt"
            find "$i" -mindepth 1 ! -type d 2>/dev/null >> "${SNAP}/arquivos_antes.txt" || true
        fi
    done
    if [[ ${#existentes[@]} -gt 0 ]]; then
        tar -C / -czpf "${SNAP}/etc-antes.tgz" --ignore-failed-read \
            "${existentes[@]}" 2>/dev/null || true
    fi
    sort -o "${SNAP}/arquivos_antes.txt" "${SNAP}/arquivos_antes.txt"

    : > "${SNAP}/servicos_antes.txt"
    for s in "${SERVICOS_SNAP[@]}"; do
        echo "$s|$(systemctl is-enabled "$s" 2>/dev/null || echo ausente)|$(systemctl is-active "$s" 2>/dev/null || echo inativo)" \
            >> "${SNAP}/servicos_antes.txt"
    done

    if command -v ufw &>/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
        echo "sim" > "${SNAP}/ufw_ativo"
    else
        echo "nao" > "${SNAP}/ufw_ativo"
    fi
    if command -v flatpak &>/dev/null && \
       flatpak remotes --system 2>/dev/null | grep -qw flathub; then
        echo "sim" > "${SNAP}/flathub_antes"
    else
        echo "nao" > "${SNAP}/flathub_antes"
    fi

    touch "${SNAP}/.completo"
    log "INFO" "Snapshot salvo em ${SNAP}"
}

# ════════════════════════════════════════════════════════════
# RESTAURAR O SISTEMA AO ESTADO ORIGINAL
# ════════════════════════════════════════════════════════════

restaurar_dir_extras() {
    local d f
    [[ -f "${SNAP}/dirs_antes.txt" ]] || return 0
    while IFS= read -r d; do
        [[ -d "$d" ]] || continue
        while IFS= read -r f; do
            if ! grep -qxF -- "$f" "${SNAP}/arquivos_antes.txt"; then
                chattr -i "$f" 2>/dev/null || true
                rm -f -- "$f"
                log "INFO" "Removido (criado pelo RRFS): $f"
            fi
        done < <(find "$d" -mindepth 1 ! -type d 2>/dev/null)
    done < "${SNAP}/dirs_antes.txt"
}

restaurar_sistema() {
    log "STEP" "Restaurando o sistema ao estado anterior..."
    local p svc en at

    # 1) RAM disk: remove o bloco do fstab + drop-ins
    if [[ -f /etc/fstab ]] && grep -q "^# >>> RRFS RAMDISK" /etc/fstab; then
        cp -a /etc/fstab /etc/fstab.rrfs-desinstalacao.bak
        sed -i '/^# >>> RRFS RAMDISK/,/^# <<< RRFS RAMDISK/d' /etc/fstab
        log "INFO" "RAM disk removido do /etc/fstab"
    fi
    rm -f /etc/systemd/system/tmp.mount.d/rrfs-ramdisk.conf \
          /etc/systemd/journald.conf.d/rrfs-ramdisk.conf \
          /etc/sysctl.d/99-rrfs-escrita.conf \
          /etc/systemd/system/clamav-freshclam.service.d/rrfs.conf \
          /etc/systemd/system/clamav-daemon.service.d/rrfs.conf \
          /etc/logrotate.d/rrfs \
          /etc/dnsmasq.d/rrfs-dns.conf \
          /etc/NetworkManager/conf.d/99-rrfs-dns.conf 2>/dev/null || true
    rm -f /etc/cron.d/rrfs-* 2>/dev/null || true
    # Encaminhador DNS do RRFS (serviço próprio; usa o programa dnsmasq
    # que já existia, então não há pacote para remover)
    systemctl disable --now rrfs-dns >> "$LOG_FILE" 2>&1 || true
    rm -f /etc/systemd/system/rrfs-dns.service
    rm -rf /etc/rrfs 2>/dev/null || true
    rmdir /etc/systemd/system/tmp.mount.d \
          /etc/systemd/journald.conf.d \
          /etc/systemd/system/clamav-freshclam.service.d \
          /etc/systemd/system/clamav-daemon.service.d 2>/dev/null || true
    systemctl daemon-reload >> "$LOG_FILE" 2>&1 || true
    sysctl --system >> "$LOG_FILE" 2>&1 || true
    systemctl restart systemd-journald >> "$LOG_FILE" 2>&1 || true

    # 2) Perfis AppArmor criados por versões antigas do RRFS
    for p in rrfs-libvirt rrfs-browsers rrfs-flatpak; do
        if [[ -f "/etc/apparmor.d/$p" ]]; then
            apparmor_parser -R "/etc/apparmor.d/$p" 2>/dev/null || true
            rm -f "/etc/apparmor.d/$p"
        fi
    done

    if [[ -f "${SNAP}/.completo" ]]; then
        # 3) Configurações exatamente como antes
        restaurar_dir_extras
        chattr -i /etc/resolv.conf 2>/dev/null || true
        if [[ -f "${SNAP}/etc-antes.tgz" ]]; then
            rm -f /etc/resolv.conf 2>/dev/null || true
            tar -C / -xzpf "${SNAP}/etc-antes.tgz" 2>/dev/null || true
            log "INFO" "Configurações restauradas (fstab, UFW, ClamAV, AppArmor, DNS, GRUB)"
        fi
        if [[ -f /etc/default/grub ]] && command -v update-grub &>/dev/null; then
            update-grub >> "$LOG_FILE" 2>&1 || true
        fi
        systemctl restart NetworkManager >> "$LOG_FILE" 2>&1 || true
        systemctl restart systemd-resolved >> "$LOG_FILE" 2>&1 || true

        # 4) UFW volta ao estado de antes
        if command -v ufw &>/dev/null; then
            if [[ "$(cat "${SNAP}/ufw_ativo" 2>/dev/null)" == "sim" ]]; then
                ufw --force reload >> "$LOG_FILE" 2>&1 || true
                log "INFO" "UFW restaurado (ativo, regras originais)"
            else
                ufw --force disable >> "$LOG_FILE" 2>&1 || true
                log "INFO" "UFW desativado (como era antes)"
            fi
        fi

        # 5) Serviços como antes
        while IFS='|' read -r svc en at; do
            [[ "$en" == "ausente" ]] && continue
            systemctl cat "$svc" &>/dev/null || continue
            if [[ "$en" == "enabled" ]]; then
                systemctl enable "$svc" >> "$LOG_FILE" 2>&1 || true
            else
                systemctl disable "$svc" >> "$LOG_FILE" 2>&1 || true
            fi
            if [[ "$at" == "active" ]]; then
                systemctl start "$svc" >> "$LOG_FILE" 2>&1 || true
            else
                systemctl stop "$svc" >> "$LOG_FILE" 2>&1 || true
            fi
        done < "${SNAP}/servicos_antes.txt"

        # 6) Flathub: só remove se NÓS adicionamos e não há apps
        if [[ "$(cat "${SNAP}/flathub_antes" 2>/dev/null)" == "nao" ]] && \
           command -v flatpak &>/dev/null; then
            if [[ -z "$(flatpak list --system --app 2>/dev/null)" ]]; then
                flatpak remote-delete --system flathub >> "$LOG_FILE" 2>&1 || true
                log "INFO" "Flathub removido (não existia antes)"
            else
                log "WARN" "Flathub mantido: há apps Flatpak de sistema instalados"
            fi
        fi
    else
        log "WARN" "Sem snapshot original: restauração parcial (RAM disk e ajustes removidos)"
    fi

    # 7) Pacotes instalados pelo RRFS
    if [[ -f "${SNAP}/pacotes_antes.txt" ]]; then
        local novos=() pkg RESP
        for pkg in "${PKGS_RRFS[@]}"; do
            if dpkg -s "$pkg" &>/dev/null && \
               ! grep -qxF "$pkg" "${SNAP}/pacotes_antes.txt"; then
                novos+=("$pkg")
            fi
        done
        if [[ ${#novos[@]} -gt 0 ]]; then
            echo -e "\n  ${W}Pacotes que o RRFS instalou (não existiam antes):${N}"
            echo -e "  ${Y}${novos[*]}${N}"
            read -rp "  Remover esses pacotes também? (s/N): " RESP
            if [[ "${RESP,,}" == "s" ]]; then
                apt-get purge -y "${novos[@]}" >> "$LOG_FILE" 2>&1 || true
                apt-get autoremove -y >> "$LOG_FILE" 2>&1 || true
                log "INFO" "Pacotes removidos"
            else
                log "INFO" "Pacotes mantidos"
            fi
        fi
    fi

    rm -rf "${SNAP}"
    log "INFO" "Sistema restaurado ao estado anterior"
}

# ── Menus ────────────────────────────────────────────────────
menu_principal() {
    echo -e "\n  ${W}Selecione uma opção:${N}\n"
    echo -e "  ${G}[1]${N} Instalar RRFS Proteção OS"
    echo -e "  ${Y}[2]${N} Reinstalar/Atualizar (mantém dados)"
    echo -e "  ${R}[3]${N} Desinstalar e restaurar o sistema (mantém dados)"
    echo -e "  ${R}[4]${N} Desinstalar COMPLETO (restaura e remove tudo)"
    echo -e "  ${B}[5]${N} Reparar instalação"
    echo -e "  ${B}[0]${N} Sair"
    echo ""
    read -rp "  Opção: " OPCAO
}

menu_novo() {
    echo -e "\n  ${W}RRFS Proteção OS não está instalado.${N}\n"
    echo -e "  ${G}[1]${N} Instalar"
    echo -e "  ${B}[0]${N} Sair"
    echo ""
    read -rp "  Opção: " OPCAO
}

# ════════════════════════════════════════════════════════════
# INSTALAÇÃO
# ════════════════════════════════════════════════════════════

instalar_dependencias() {
    log "STEP" "Instalando dependências do sistema..."
    apt-get update -qq >> "$LOG_FILE" 2>&1 || true
    local falhos=() pkg
    for pkg in "${PKGS_RRFS[@]}"; do
        if ! dpkg -s "$pkg" 2>/dev/null | grep -q "^Status: install ok installed"; then
            if apt-get install -y "$pkg" >> "$LOG_FILE" 2>&1; then
                log "INFO" "✓ $pkg"
            else
                falhos+=("$pkg"); log "WARN" "✗ $pkg (continuando...)"
            fi
        fi
    done
    if [[ ${#falhos[@]} -gt 0 ]]; then
        log "WARN" "Pacotes com falha: ${falhos[*]}"
    fi
    return 0
}

criar_estrutura() {
    log "STEP" "Criando estrutura de diretórios..."
    local d
    for d in "${INSTALL_DIR}" "${INSTALL_DIR}/modulos" "${INSTALL_DIR}/templates" \
             "${INSTALL_DIR}/templates/static" "${DADOS_DIR}" \
             "${DADOS_DIR}/quarentena" "${DADOS_DIR}/logs" "${DADOS_DIR}/backup" \
             "/var/log/rrfs"; do
        mkdir -p "$d"; chmod 755 "$d"
    done
    log "INFO" "Estrutura criada"
}

criar_venv() {
    log "STEP" "Criando ambiente virtual Python..."
    if [[ -d "${VENV_DIR}" && ! -f "${VENV_DIR}/bin/python" ]]; then
        log "WARN" "Venv corrompido, recriando..."
        rm -rf "${VENV_DIR}"
    fi
    if [[ ! -d "${VENV_DIR}" ]]; then
        $PYTHON_BIN -m venv "${VENV_DIR}" >> "$LOG_FILE" 2>&1
        log "INFO" "Venv criado"
    fi
    "${VENV_DIR}/bin/pip" install --disable-pip-version-check --upgrade pip \
        >> "$LOG_FILE" 2>&1 || true

    log "STEP" "Instalando bibliotecas Python (requirements.txt)..."
    local SRC_DIR REQ lib
    SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    REQ="${SRC_DIR}/requirements.txt"
    if "${VENV_DIR}/bin/pip" install --disable-pip-version-check \
            -r "$REQ" >> "$LOG_FILE" 2>&1; then
        log "INFO" "Bibliotecas instaladas"
    else
        log "WARN" "Instalação em bloco falhou; tentando uma a uma..."
        while IFS= read -r lib; do
            [[ -z "$lib" || "$lib" == \#* ]] && continue
            if "${VENV_DIR}/bin/pip" install --disable-pip-version-check \
                    "$lib" >> "$LOG_FILE" 2>&1; then
                log "INFO" "✓ ${lib%%>=*}"
            else
                log "WARN" "✗ ${lib%%>=*}"
            fi
        done < "$REQ"
    fi
}

copiar_arquivos() {
    log "STEP" "Copiando arquivos do sistema..."
    local SRC_DIR mod
    SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    cp "${SRC_DIR}/main.py" "${INSTALL_DIR}/"
    cp "${SRC_DIR}/requirements.txt" "${INSTALL_DIR}/"
    chmod +x "${INSTALL_DIR}/main.py"
    log "INFO" "✓ main.py"

    touch "${INSTALL_DIR}/modulos/__init__.py"
    for mod in "${SRC_DIR}/modulos"/*.py; do
        [[ -f "$mod" ]] || continue
        cp "$mod" "${INSTALL_DIR}/modulos/"
        log "INFO" "✓ $(basename "$mod")"
    done

    cp -r "${SRC_DIR}/templates/." "${INSTALL_DIR}/templates/" 2>/dev/null || true
    log "INFO" "✓ templates"

    chown -R root:root "${INSTALL_DIR}"
    chmod -R go-w "${INSTALL_DIR}"
    chmod 700 "${DADOS_DIR}"
    log "INFO" "Arquivos copiados"
}

criar_servico() {
    log "STEP" "Criando serviço systemd..."
    cat > "${SERVICE_FILE}" << EOF
[Unit]
Description=RRFS Proteção OS - Desktop/Notebook Debian
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=${INSTALL_DIR}
Environment="PYTHONUNBUFFERED=1"
# Painel SOMENTE local (127.0.0.1). Não altere sem entender o risco.
Environment="RRFS_HOST=127.0.0.1"
ExecStart=${VENV_DIR}/bin/python3 ${INSTALL_DIR}/main.py
Restart=always
RestartSec=10
StandardOutput=append:/var/log/rrfs/sistema.log
StandardError=append:/var/log/rrfs/erro.log
NoNewPrivileges=no
PrivateTmp=no
LimitNOFILE=65536
LimitNPROC=4096
TimeoutStartSec=60
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}" >> "$LOG_FILE" 2>&1
    log "INFO" "Serviço criado: ${SERVICE_NAME}"
}

iniciar_servico() {
    log "STEP" "Iniciando serviço RRFS..."
    systemctl restart "${SERVICE_NAME}" >> "$LOG_FILE" 2>&1 || true
    sleep 5
    if systemctl is-active "${SERVICE_NAME}" &>/dev/null; then
        log "INFO" "Serviço ativo! ✓"
    else
        log "WARN" "Verifique: journalctl -u ${SERVICE_NAME} -f"
    fi
}

configuracao_inicial() {
    log "STEP" "Configuração inicial do sistema..."

    # UFW: o painel é local, então NENHUMA porta é aberta para a rede.
    if command -v ufw &>/dev/null; then
        if ! ufw status | grep -q "Status: active"; then
            log "INFO" "Ativando UFW (bloqueia entradas, libera saídas)..."
            ufw default deny incoming >> "$LOG_FILE" 2>&1 || true
            ufw default allow outgoing >> "$LOG_FILE" 2>&1 || true
            echo "y" | ufw enable >> "$LOG_FILE" 2>&1 || true
        fi
    fi

    if command -v flatpak &>/dev/null; then
        flatpak remote-add --if-not-exists flathub \
            https://flathub.org/repo/flathub.flatpakrepo \
            >> "$LOG_FILE" 2>&1 || true
        log "INFO" "Flatpak Flathub configurado"
    fi

    # Rotação dos logs do RRFS (copytruncate: o serviço mantém o arquivo aberto)
    cat > /etc/logrotate.d/rrfs << 'EOF'
/var/log/rrfs/*.log {
    weekly
    rotate 4
    size 5M
    compress
    missingok
    notifempty
    copytruncate
}
EOF

    if [[ ! -f "${DADOS_DIR}/dns_config.json" ]]; then
        cat > "${DADOS_DIR}/dns_config.json" << 'DNSJSON'
{
  "dns_primario": "1.1.1.1",
  "dns_secundario": "1.0.0.1",
  "dns_nome": "Cloudflare",
  "preset": "cloudflare",
  "proteger": true,
  "configurado": false
}
DNSJSON
        log "INFO" "Config DNS inicial criada"
    fi
}

instalar_tudo() {
    verificar_fontes
    snapshot_original            # ANTES de qualquer alteração
    destravar_sistema
    instalar_dependencias
    criar_estrutura
    criar_venv
    copiar_arquivos
    configuracao_inicial
    criar_servico
    iniciar_servico
}

reinstalar() {
    log "STEP" "Reinstalação/atualização (dados preservados)..."
    verificar_fontes
    snapshot_original            # só cria se ainda não existir
    systemctl stop "${SERVICE_NAME}" >> "$LOG_FILE" 2>&1 || true
    destravar_sistema
    instalar_dependencias
    criar_estrutura
    criar_venv
    copiar_arquivos              # sobrescreve código; dados e venv ficam
    configuracao_inicial
    criar_servico
    iniciar_servico
}

reparar() {
    log "STEP" "Reparando instalação..."
    reinstalar
}

desinstalar() {
    local manter_dados="${1:-true}" CONFIRM BKP
    log "STEP" "Desinstalação..."
    echo -e "\n  ${R}[ATENÇÃO]${N} O RRFS será removido e o sistema voltará"
    echo -e "  ao estado de antes da instalação."
    if [[ "$manter_dados" == "true" ]]; then
        echo -e "  ${Y}Seus dados ficarão em /root/rrfs_dados_backup_[data]${N}"
    else
        echo -e "  ${R}TODOS os dados do RRFS serão apagados!${N}"
    fi
    read -rp "  Confirma? (s/N): " CONFIRM
    if [[ "${CONFIRM,,}" != "s" ]]; then
        log "INFO" "Desinstalação cancelada"; return 0
    fi

    systemctl stop "${SERVICE_NAME}" >> "$LOG_FILE" 2>&1 || true
    systemctl disable "${SERVICE_NAME}" >> "$LOG_FILE" 2>&1 || true
    destravar_sistema

    if [[ "$manter_dados" == "true" && -d "${DADOS_DIR}" ]]; then
        BKP="/root/rrfs_dados_backup_$(date +%Y%m%d_%H%M%S)"
        cp -a "${DADOS_DIR}" "${BKP}"
        log "INFO" "Dados salvos em: ${BKP}"
    fi

    restaurar_sistema

    rm -f "${SERVICE_FILE}"
    systemctl daemon-reload >> "$LOG_FILE" 2>&1 || true
    rm -rf "${INSTALL_DIR}"
    if [[ "$manter_dados" == "false" ]]; then rm -rf /var/log/rrfs; fi

    echo -e "\n  ${G}[✓] RRFS Proteção OS removido e sistema restaurado!${N}"
    echo -e "  ${Y}Reinicie o computador para concluir (RAM disk/GRUB).${N}\n"
}

mostrar_conclusao() {
    echo ""
    echo -e "  ${G}╔══════════════════════════════════════╗${N}"
    echo -e "  ${G}║   RRFS Proteção OS - Instalado! ✓    ║${N}"
    echo -e "  ${G}╚══════════════════════════════════════╝${N}"
    echo ""
    echo -e "  ${W}🌐 Painel (somente neste computador):${N}"
    echo -e "  ${C}   http://localhost:${PORTA}${N}"
    echo -e "  ${W}🔑 Senha:${N} senha do usuário root do sistema"
    echo ""
    echo -e "  ${W}📋 Comandos úteis:${N}"
    echo -e "  ${Y}   systemctl status ${SERVICE_NAME}${N}"
    echo -e "  ${Y}   journalctl -u ${SERVICE_NAME} -f${N}"
    echo ""
    echo -e "  ${B}🛡️  O sistema autônomo verifica a segurança a cada 30 min.${N}"
    echo -e "  ${B}🧠 RAM disk configurado: reinicie para ativar.${N}"
    echo ""
}

main() {
    mkdir -p "$(dirname "$LOG_FILE")"; touch "$LOG_FILE"
    echo "=== Instalador RRFS iniciado em $(date) ===" >> "$LOG_FILE"

    banner
    verificar_root
    verificar_debian
    verificar_python

    if detectar_instalacao; then
        echo -e "  ${Y}✓ RRFS Proteção OS já está instalado.${N}"
        menu_principal
        case "$OPCAO" in
            1) log "WARN" "Já instalado. Use a opção 2 para atualizar." ;;
            2) reinstalar; mostrar_conclusao ;;
            3) desinstalar "true" ;;
            4) desinstalar "false" ;;
            5) reparar; mostrar_conclusao ;;
            0) echo -e "\n  ${B}Saindo...${N}\n"; exit 0 ;;
            *) log "ERROR" "Opção inválida"; exit 1 ;;
        esac
    else
        menu_novo
        case "$OPCAO" in
            1) log "STEP" "=== INSTALAÇÃO RRFS Proteção OS ==="
               instalar_tudo; mostrar_conclusao ;;
            0) echo -e "\n  ${B}Saindo...${N}\n"; exit 0 ;;
            *) log "ERROR" "Opção inválida"; exit 1 ;;
        esac
    fi
}

main "$@"
