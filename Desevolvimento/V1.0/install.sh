#!/usr/bin/env bash
# -*- coding: utf-8 -*-
# ============================================================
# RRFS Proteção OS - Instalador
# Compatível: Debian 11/12 Desktop/Notebook
# ============================================================

set -euo pipefail

# ── Cores ────────────────────────────────────────────────────
R='\033[0;31m'  # Vermelho
G='\033[0;32m'  # Verde
Y='\033[1;33m'  # Amarelo
B='\033[0;34m'  # Azul
C='\033[0;36m'  # Ciano
W='\033[1;37m'  # Branco
N='\033[0m'     # Reset

# ── Configurações ────────────────────────────────────────────
INSTALL_DIR="/opt/rrfs-protecao"
SERVICE_NAME="rrfs-protecao"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
VENV_DIR="${INSTALL_DIR}/venv"
DADOS_DIR="${INSTALL_DIR}/dados"
LOG_FILE="/var/log/rrfs_install.log"
PORTA=2562
PYTHON_MIN="3.9"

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

# ── Log ──────────────────────────────────────────────────────
log() {
    local nivel="$1"
    local msg="$2"
    local ts
    ts=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[$ts] [$nivel] $msg" >> "$LOG_FILE" 2>/dev/null || true
    case "$nivel" in
        INFO)  echo -e "  ${G}[✓]${N} $msg" ;;
        WARN)  echo -e "  ${Y}[!]${N} $msg" ;;
        ERROR) echo -e "  ${R}[✗]${N} $msg" ;;
        STEP)  echo -e "\n  ${C}[→]${N} ${W}$msg${N}" ;;
    esac
}

# ── Verificar Root ───────────────────────────────────────────
verificar_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "\n  ${R}[✗] Execute como root: sudo bash instalar.sh${N}\n"
        exit 1
    fi
}

# ── Verificar Debian ─────────────────────────────────────────
verificar_debian() {
    if [[ ! -f /etc/debian_version ]]; then
        log "ERROR" "Sistema não é Debian/Ubuntu"
        exit 1
    fi
    DEBIAN_VERSION=$(cat /etc/debian_version)
    log "INFO" "Debian detectado: $DEBIAN_VERSION"
}

# ── Verificar Python ─────────────────────────────────────────
verificar_python() {
    local py_bin=""
    for py in python3.11 python3.10 python3.9 python3; do
        if command -v "$py" &>/dev/null; then
            py_bin="$py"
            break
        fi
    done

    if [[ -z "$py_bin" ]]; then
        log "WARN" "Python3 não encontrado, instalando..."
        apt-get install -y python3 python3-pip python3-venv \
            >> "$LOG_FILE" 2>&1
        py_bin="python3"
    fi

    PYTHON_BIN=$(command -v "$py_bin")
    log "INFO" "Python: $PYTHON_BIN ($($PYTHON_BIN --version 2>&1))"
}

# ── Detectar sistema instalado ───────────────────────────────
detectar_instalacao() {
    if [[ -f "${SERVICE_FILE}" ]] || \
       [[ -d "${INSTALL_DIR}" && -f "${INSTALL_DIR}/rrfs.py" ]]; then
        return 0  # instalado
    fi
    return 1  # não instalado
}

# ── Menu Principal ───────────────────────────────────────────
menu_principal() {
    echo -e "\n  ${W}Selecione uma opção:${N}\n"
    echo -e "  ${G}[1]${N} Instalar RRFS Proteção OS"
    echo -e "  ${Y}[2]${N} Reinstalar (mantém dados)"
    echo -e "  ${R}[3]${N} Desinstalar (mantém dados)"
    echo -e "  ${R}[4]${N} Desinstalar COMPLETO (remove tudo)"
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

    local pkgs=(
        # Python
        python3 python3-pip python3-venv python3-dev
        # ClamAV
        clamav clamav-daemon clamav-freshclam clamav-base
        # AppArmor
        apparmor apparmor-utils
        apparmor-profiles apparmor-profiles-extra
        # Firewall
        ufw iptables
        # Flatpak
        flatpak
        # Sistema
        chattr e2fsprogs util-linux
        # Utilitários
        curl wget net-tools iproute2
        git lsof
        # Build
        build-essential libssl-dev libffi-dev
        # DNS/Rede
        dnsmasq resolvconf
    )

    local falhos=()
    for pkg in "${pkgs[@]}"; do
        if ! dpkg -l "$pkg" 2>/dev/null | grep -q "^ii"; then
            if ! apt-get install -y "$pkg" \
                    >> "$LOG_FILE" 2>&1; then
                falhos+=("$pkg")
                log "WARN" "Falha ao instalar: $pkg (continuando...)"
            else
                log "INFO" "Instalado: $pkg"
            fi
        else
            log "INFO" "Já instalado: $pkg"
        fi
    done

    if [[ ${#falhos[@]} -gt 0 ]]; then
        log "WARN" "Pacotes com falha: ${falhos[*]}"
    fi
}

criar_estrutura() {
    log "STEP" "Criando estrutura de diretórios..."

    local dirs=(
        "${INSTALL_DIR}"
        "${INSTALL_DIR}/modulos"
        "${INSTALL_DIR}/templates"
        "${DADOS_DIR}"
        "${DADOS_DIR}/quarentena"
        "${DADOS_DIR}/logs"
        "/var/log/rrfs"
    )

    for d in "${dirs[@]}"; do
        mkdir -p "$d"
        log "INFO" "Diretório: $d"
    done

    # __init__.py
    touch "${INSTALL_DIR}/modulos/__init__.py"
}

criar_venv() {
    log "STEP" "Criando ambiente virtual Python..."

    if [[ ! -d "${VENV_DIR}" ]]; then
        $PYTHON_BIN -m venv "${VENV_DIR}" \
            >> "$LOG_FILE" 2>&1
        log "INFO" "Venv criado: ${VENV_DIR}"
    else
        log "INFO" "Venv existente mantido"
    fi

    # Atualizar pip
    "${VENV_DIR}/bin/pip" install --upgrade pip \
        >> "$LOG_FILE" 2>&1

    log "STEP" "Instalando bibliotecas Python..."

    local libs=(
        "flask>=2.3.0"
        "flask-login>=0.6.0"
        "werkzeug>=2.3.0"
        "requests>=2.31.0"
        "psutil>=5.9.0"
        "schedule>=1.2.0"
        "dnspython>=2.4.0"
    )

    for lib in "${libs[@]}"; do
        if "${VENV_DIR}/bin/pip" install "$lib" \
                >> "$LOG_FILE" 2>&1; then
            log "INFO" "Lib instalada: $lib"
        else
            log "WARN" "Falha lib: $lib"
        fi
    done
}

instalar_auth_deps() {
    log "STEP" "Instalando dependências de autenticação..."

    # libxcrypt-dev para suporte a yescrypt (Debian 11+)
    apt-get install -y \
        libxcrypt-dev \
        libpam0g-dev \
        python3-dev \
        2>/dev/null || true

    # passlib para fallback yescrypt
    "${VENV_DIR}/bin/pip" install passlib \
        >> "$LOG_FILE" 2>&1 || true

    # Verificar tipo de hash do root
    local HASH_TIPO=""
    if [[ -r /etc/shadow ]]; then
        HASH_TIPO=$(grep "^root:" /etc/shadow \
            | cut -d: -f2 | cut -c1-4)
    fi

    log "INFO" "Hash root: ${HASH_TIPO:-desconhecido}"

    if [[ "$HASH_TIPO" == "\$y\$" ]]; then
        log "INFO" "Sistema usa yescrypt - instalando suporte..."
        "${VENV_DIR}/bin/pip" install \
            passlib[bcrypt] >> "$LOG_FILE" 2>&1 || true
    fi

    # Garantir que o serviço roda como root
    # para acessar /etc/shadow
    log "INFO" "Verificando permissões shadow..."
    if ! [[ -r /etc/shadow ]]; then
        log "WARN" "RRFS precisa rodar como root para ler shadow"
    fi
}

copiar_arquivos() {
    log "STEP" "Copiando arquivos do sistema..."

    # Diretório onde o instalador está
    local SRC_DIR
    SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    # Copiar arquivos Python
    for f in rrfs.py; do
        if [[ -f "${SRC_DIR}/${f}" ]]; then
            cp "${SRC_DIR}/${f}" "${INSTALL_DIR}/"
            log "INFO" "Copiado: $f"
        fi
    done

    # Copiar módulos
    if [[ -d "${SRC_DIR}/modulos" ]]; then
        cp -r "${SRC_DIR}/modulos/." \
            "${INSTALL_DIR}/modulos/"
        log "INFO" "Módulos copiados"
    fi

    # Copiar templates
    if [[ -d "${SRC_DIR}/templates" ]]; then
        cp -r "${SRC_DIR}/templates/." \
            "${INSTALL_DIR}/templates/"
        log "INFO" "Templates copiados"
    fi

    # Permissões
    chown -R root:root "${INSTALL_DIR}"
    chmod -R 750 "${INSTALL_DIR}"
    chmod -R 700 "${DADOS_DIR}"
    chmod +x "${INSTALL_DIR}/rrfs.py" 2>/dev/null || true
}

criar_servico() {
    log "STEP" "Criando serviço systemd..."

    cat > "${SERVICE_FILE}" << EOF
[Unit]
Description=RRFS Proteção OS - Desktop/Notebook
Documentation=https://github.com/rrfs
After=network.target network-online.target
Wants=network-online.target
After=multi-user.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=${INSTALL_DIR}
ExecStart=${VENV_DIR}/bin/python3 ${INSTALL_DIR}/rrfs.py
Restart=always
RestartSec=10
StandardOutput=append:/var/log/rrfs/sistema.log
StandardError=append:/var/log/rrfs/erro.log

# Segurança
NoNewPrivileges=no
PrivateTmp=no

# Limites
LimitNOFILE=65536
LimitNPROC=4096

# Timeout
TimeoutStartSec=60
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}" >> "$LOG_FILE" 2>&1
    log "INFO" "Serviço criado e habilitado: ${SERVICE_NAME}"
}

iniciar_servico() {
    log "STEP" "Iniciando serviço RRFS..."

    systemctl start "${SERVICE_NAME}" >> "$LOG_FILE" 2>&1 || true
    sleep 3

    if systemctl is-active "${SERVICE_NAME}" &>/dev/null; then
        log "INFO" "Serviço rodando!"
    else
        log "WARN" "Serviço pode demorar para iniciar."
        log "WARN" "Verifique: journalctl -u ${SERVICE_NAME} -f"
    fi
}

configuracao_inicial() {
    log "STEP" "Configuração inicial do sistema..."

    # UFW básico
    if command -v ufw &>/dev/null; then
        ufw --force reset >> "$LOG_FILE" 2>&1 || true
        ufw default deny incoming >> "$LOG_FILE" 2>&1 || true
        ufw default allow outgoing >> "$LOG_FILE" 2>&1 || true
        ufw allow "${PORTA}/tcp" comment 'RRFS Web' \
            >> "$LOG_FILE" 2>&1 || true
        echo "y" | ufw enable >> "$LOG_FILE" 2>&1 || true
        log "INFO" "UFW configurado"
    fi

    # Flatpak remote (se não existir)
    if command -v flatpak &>/dev/null; then
        flatpak remote-add --if-not-exists flathub \
            https://flathub.org/repo/flathub.flatpakrepo \
            >> "$LOG_FILE" 2>&1 || true
        log "INFO" "Flatpak Flathub configurado"
    fi

    # Criar config inicial de DNS
    cat > "${DADOS_DIR}/dns_config.json" << 'DNSJSON'
{
  "dns_primario": "1.1.1.1",
  "dns_secundario": "1.0.0.1",
  "dns_nome": "Cloudflare",
  "proteger": true,
  "configurado": false
}
DNSJSON
    log "INFO" "Config DNS inicial criada"
}

# ════════════════════════════════════════════════════════════
# REINSTALAÇÃO
# ════════════════════════════════════════════════════════════

reinstalar() {
    log "STEP" "Iniciando reinstalação (dados preservados)..."

    # Parar serviço
    if systemctl is-active "${SERVICE_NAME}" &>/dev/null; then
        log "INFO" "Parando serviço..."
        systemctl stop "${SERVICE_NAME}" >> "$LOG_FILE" 2>&1
        sleep 2
    fi

    # Preservar dados e venv
    local TMP_DADOS="/tmp/rrfs_dados_backup_$$"
    local TMP_VENV="/tmp/rrfs_venv_backup_$$"

    if [[ -d "${DADOS_DIR}" ]]; then
        cp -r "${DADOS_DIR}" "${TMP_DADOS}"
        log "INFO" "Dados preservados em temp"
    fi

    if [[ -d "${VENV_DIR}" ]]; then
        cp -r "${VENV_DIR}" "${TMP_VENV}"
        log "INFO" "Venv preservado em temp"
    fi

    # Remover sistema (exceto dados e venv)
    find "${INSTALL_DIR}" -mindepth 1 \
        ! -path "${DADOS_DIR}*" \
        ! -path "${VENV_DIR}*" \
        -delete 2>/dev/null || true

    # Recriar estrutura
    criar_estrutura

    # Restaurar dados
    if [[ -d "${TMP_DADOS}" ]]; then
        cp -r "${TMP_DADOS}/." "${DADOS_DIR}/"
        rm -rf "${TMP_DADOS}"
        log "INFO" "Dados restaurados"
    fi

    # Verificar/atualizar venv
    if [[ -d "${TMP_VENV}" ]]; then
        if [[ ! -d "${VENV_DIR}" ]]; then
            cp -r "${TMP_VENV}" "${VENV_DIR}"
        fi
        rm -rf "${TMP_VENV}"
    fi

    # Atualizar libs Python
    log "STEP" "Verificando/atualizando bibliotecas..."
    "${VENV_DIR}/bin/pip" install --upgrade \
        flask flask-login werkzeug requests \
        psutil schedule dnspython \
        >> "$LOG_FILE" 2>&1 || true

    # Copiar novos arquivos
    copiar_arquivos

    # Recriar serviço
    criar_servico

    # Reiniciar
    iniciar_servico

    log "INFO" "Reinstalação concluída!"
}

# ════════════════════════════════════════════════════════════
# DESINSTALAÇÃO
# ════════════════════════════════════════════════════════════

desinstalar() {
    local manter_dados="${1:-true}"

    log "STEP" "Iniciando desinstalação..."

    echo -e "\n  ${R}[ATENÇÃO]${N} Esta ação irá remover o RRFS Proteção OS."
    if [[ "$manter_dados" == "true" ]]; then
        echo -e "  ${Y}Os dados (${DADOS_DIR}) serão preservados.${N}"
    else
        echo -e "  ${R}TODOS os dados serão removidos permanentemente!${N}"
    fi
    echo ""
    read -rp "  Confirma? (s/N): " CONFIRM
    if [[ "${CONFIRM,,}" != "s" ]]; then
        log "INFO" "Desinstalação cancelada"
        return
    fi

    # Parar e desabilitar serviço
    if systemctl is-active "${SERVICE_NAME}" \
            &>/dev/null 2>&1; then
        systemctl stop "${SERVICE_NAME}" \
            >> "$LOG_FILE" 2>&1 || true
        log "INFO" "Serviço parado"
    fi

    if systemctl is-enabled "${SERVICE_NAME}" \
            &>/dev/null 2>&1; then
        systemctl disable "${SERVICE_NAME}" \
            >> "$LOG_FILE" 2>&1 || true
        log "INFO" "Serviço desabilitado"
    fi

    # Remover service file
    if [[ -f "${SERVICE_FILE}" ]]; then
        rm -f "${SERVICE_FILE}"
        systemctl daemon-reload >> "$LOG_FILE" 2>&1 || true
        log "INFO" "Serviço systemd removido"
    fi

    # Destravar sistema se estiver travado
    log "INFO" "Destravando sistema (chattr)..."
    chattr -R -i / 2>/dev/null || true
    chattr -i /etc/resolv.conf 2>/dev/null || true

    if [[ "$manter_dados" == "true" ]]; then
        # Manter dados, remover resto
        log "INFO" "Removendo sistema (mantendo dados)..."

        # Fazer backup dos dados fora do INSTALL_DIR
        local BACKUP_DADOS="/root/rrfs_dados_backup_$(date +%Y%m%d_%H%M%S)"
        if [[ -d "${DADOS_DIR}" ]]; then
            cp -r "${DADOS_DIR}" "${BACKUP_DADOS}"
            log "INFO" "Dados salvos em: ${BACKUP_DADOS}"
        fi

        # Remover tudo
        rm -rf "${INSTALL_DIR}"
        log "INFO" "Sistema removido"
        log "INFO" "Dados preservados em: ${BACKUP_DADOS}"

    else
        # Remover TUDO
        log "INFO" "Removendo TUDO..."
        rm -rf "${INSTALL_DIR}"
        rm -rf /var/log/rrfs
        log "INFO" "Remoção completa realizada"
    fi

    # Remover regra UFW do RRFS
    ufw delete allow "${PORTA}/tcp" \
        >> "$LOG_FILE" 2>&1 || true

    # Remover cron RRFS
    rm -f /etc/cron.d/rrfs-* 2>/dev/null || true

    echo -e "\n  ${G}[✓] RRFS Proteção OS removido com sucesso!${N}\n"
}

# ════════════════════════════════════════════════════════════
# CONCLUSÃO
# ════════════════════════════════════════════════════════════

mostrar_conclusao() {
    # Detectar IP local
    local IP_LOCAL
    IP_LOCAL=$(hostname -I 2>/dev/null | \
        awk '{print $1}' || echo "localhost")

    echo ""
    echo -e "  ${G}╔══════════════════════════════════════╗${N}"
    echo -e "  ${G}║   RRFS Proteção OS - Instalado!      ║${N}"
    echo -e "  ${G}╚══════════════════════════════════════╝${N}"
    echo ""
    echo -e "  ${W}Acesso à interface web:${N}"
    echo -e "  ${C}http://localhost:${PORTA}${N}"
    echo -e "  ${C}http://${IP_LOCAL}:${PORTA}${N}"
    echo ""
    echo -e "  ${W}Senha inicial:${N} senha do root do sistema"
    echo ""
    echo -e "  ${W}Comandos úteis:${N}"
    echo -e "  ${Y}systemctl status ${SERVICE_NAME}${N}"
    echo -e "  ${Y}journalctl -u ${SERVICE_NAME} -f${N}"
    echo -e "  ${Y}systemctl restart ${SERVICE_NAME}${N}"
    echo ""
    echo -e "  ${B}Log de instalação: ${LOG_FILE}${N}"
    echo ""
}

# ════════════════════════════════════════════════════════════
# MAIN
# ════════════════════════════════════════════════════════════

main() {
    # Inicializar log
    mkdir -p "$(dirname "$LOG_FILE")"
    touch "$LOG_FILE"

    banner
    verificar_root
    verificar_debian
    verificar_python

    if detectar_instalacao; then
        # Já instalado - mostrar menu completo
        echo -e "  ${Y}RRFS Proteção OS já está instalado.${N}"
        menu_principal

        case "$OPCAO" in
            1)
                log "WARN" "Sistema já instalado. Use opção 2 para reinstalar."
                ;;
            2)
                reinstalar
                mostrar_conclusao
                ;;
            3)
                desinstalar "true"
                ;;
            4)
                desinstalar "false"
                ;;
            0)
                echo -e "\n  ${B}Saindo...${N}\n"
                exit 0
                ;;
            *)
                log "ERROR" "Opção inválida"
                ;;
        esac
    else
        # Não instalado
        menu_novo

        case "$OPCAO" in
            1)
                log "STEP" "=== INSTALAÇÃO RRFS Proteção OS ==="
                instalar_dependencias
                criar_estrutura
                criar_venv
                copiar_arquivos
                configuracao_inicial
                criar_servico
                iniciar_servico
                mostrar_conclusao
                ;;
            0)
                echo -e "\n  ${B}Saindo...${N}\n"
                exit 0
                ;;
            *)
                log "ERROR" "Opção inválida"
                ;;
        esac
    fi
}

main "$@"
