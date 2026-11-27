#!/usr/bin/env bash
# -*- coding: utf-8 -*-
# ============================================================
# RRFS Proteção OS - Instalador
# Compatível: Debian 11/12/13 Desktop/Notebook
# CORRIGIDO: Destravar sistema antes de reinstalar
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
    for py in python3.13 python3.12 python3.11 python3.10 python3.9 python3; do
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
    PYTHON_VERSION=$($PYTHON_BIN --version 2>&1 | awk '{print $2}')
    log "INFO" "Python: $PYTHON_BIN ($PYTHON_VERSION)"
}

# ── Detectar sistema instalado ───────────────────────────────
detectar_instalacao() {
    if [[ -f "${SERVICE_FILE}" ]] || \
       [[ -d "${INSTALL_DIR}" && -f "${INSTALL_DIR}/main.py" ]]; then
        return 0  # instalado
    fi
    return 1  # não instalado
}

# ── Destravar sistema completo ───────────────────────────────
destravar_sistema() {
    log "STEP" "Destravando sistema (chattr -i)..."

    # Destravar diretórios críticos
    local dirs_destravar=(
        "/bin"
        "/sbin"
        "/usr/bin"
        "/usr/sbin"
        "/usr/lib"
        "/lib"
        "/lib32"
        "/lib64"
        "/opt"
        "/etc"
        "${INSTALL_DIR}"
    )

    for d in "${dirs_destravar[@]}"; do
        if [[ -d "$d" ]]; then
            chattr -R -i "$d" 2>/dev/null || true
            chattr -i "$d" 2>/dev/null || true
        fi
    done

    # Arquivos específicos
    chattr -i /etc/resolv.conf 2>/dev/null || true
    chattr -i /etc/passwd 2>/dev/null || true
    chattr -i /etc/shadow 2>/dev/null || true
    chattr -i /etc/group 2>/dev/null || true

    log "INFO" "Sistema destravado para instalação"
}

# ── Menu Principal ───────────────────────────────────────────
menu_principal() {
    echo -e "\n  ${W}Selecione uma opção:${N}\n"
    echo -e "  ${G}[1]${N} Instalar RRFS Proteção OS"
    echo -e "  ${Y}[2]${N} Reinstalar/Atualizar (mantém dados)"
    echo -e "  ${R}[3]${N} Desinstalar (mantém dados)"
    echo -e "  ${R}[4]${N} Desinstalar COMPLETO (remove tudo)"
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
        attr e2fsprogs util-linux
        # Utilitários
        curl wget net-tools iproute2
        git lsof procps
        # Build
        build-essential libssl-dev libffi-dev
        # Crypt/Auth (yescrypt)
        libxcrypt-dev libpam0g-dev
        # DNS/Rede
        dnsutils
        # Notificações
        libnotify-bin
    )

    local falhos=()
    for pkg in "${pkgs[@]}"; do
        if ! dpkg -l "$pkg" 2>/dev/null | grep -q "^ii"; then
            if apt-get install -y "$pkg" \
                    >> "$LOG_FILE" 2>&1; then
                log "INFO" "✓ $pkg"
            else
                falhos+=("$pkg")
                log "WARN" "✗ $pkg (continuando...)"
            fi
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
        "${INSTALL_DIR}/templates/static"
        "${DADOS_DIR}"
        "${DADOS_DIR}/quarentena"
        "${DADOS_DIR}/logs"
        "/var/log/rrfs"
    )

    for d in "${dirs[@]}"; do
        mkdir -p "$d"
        chmod 755 "$d"
    done

    log "INFO" "Estrutura criada"
}

criar_venv() {
    log "STEP" "Criando ambiente virtual Python..."

    # Remover venv antigo se existir e estiver corrompido
    if [[ -d "${VENV_DIR}" ]] && \
       ! [[ -f "${VENV_DIR}/bin/python" ]]; then
        log "WARN" "Venv corrompido, recriando..."
        rm -rf "${VENV_DIR}"
    fi

    if [[ ! -d "${VENV_DIR}" ]]; then
        $PYTHON_BIN -m venv "${VENV_DIR}" \
            >> "$LOG_FILE" 2>&1
        log "INFO" "Venv criado"
    else
        log "INFO" "Venv existente"
    fi

    # Atualizar pip
    "${VENV_DIR}/bin/pip" install --upgrade pip \
        >> "$LOG_FILE" 2>&1

    log "STEP" "Instalando bibliotecas Python..."

    local libs=(
        "flask>=2.3.0"
        "werkzeug>=2.3.0"
        "requests>=2.31.0"
        "psutil>=5.9.0"
        "schedule>=1.2.0"
        "dnspython>=2.4.0"
        "passlib>=1.7.4"
    )

    for lib in "${libs[@]}"; do
        if "${VENV_DIR}/bin/pip" install "$lib" \
                >> "$LOG_FILE" 2>&1; then
            log "INFO" "✓ ${lib%%>=*}"
        else
            log "WARN" "✗ ${lib%%>=*}"
        fi
    done
}

copiar_arquivos() {
    log "STEP" "Copiando arquivos do sistema..."

    # Diretório onde o instalador está
    local SRC_DIR
    SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    # Verificar se arquivos existem
    if [[ ! -f "${SRC_DIR}/main.py" ]]; then
        log "ERROR" "main.py não encontrado em ${SRC_DIR}"
        log "ERROR" "Execute o instalador do diretório do projeto"
        exit 1
    fi

    # Copiar main.py
    cp "${SRC_DIR}/main.py" "${INSTALL_DIR}/"
    chmod +x "${INSTALL_DIR}/main.py"
    log "INFO" "✓ main.py"

    # Copiar módulos
    if [[ -d "${SRC_DIR}/modulos" ]]; then
        # Criar __init__.py primeiro
        touch "${INSTALL_DIR}/modulos/__init__.py"

        # Copiar todos os módulos
        for mod in "${SRC_DIR}/modulos"/*.py; do
            if [[ -f "$mod" ]]; then
                cp "$mod" "${INSTALL_DIR}/modulos/"
                log "INFO" "✓ $(basename "$mod")"
            fi
        done
    else
        log "ERROR" "Diretório modulos/ não encontrado"
        exit 1
    fi

    # Copiar templates
    if [[ -d "${SRC_DIR}/templates" ]]; then
        cp -r "${SRC_DIR}/templates/"* \
            "${INSTALL_DIR}/templates/" 2>/dev/null || true
        log "INFO" "✓ templates"
    else
        log "ERROR" "Diretório templates/ não encontrado"
        exit 1
    fi

    # Permissões
    chown -R root:root "${INSTALL_DIR}"
    chmod -R 755 "${INSTALL_DIR}"
    chmod 700 "${DADOS_DIR}"

    log "INFO" "Arquivos copiados"
}

criar_servico() {
    log "STEP" "Criando serviço systemd..."

    cat > "${SERVICE_FILE}" << EOF
[Unit]
Description=RRFS Proteção OS - Desktop/Notebook Debian
Documentation=https://github.com/rrfs-protecao
After=network.target network-online.target
Wants=network-online.target
After=multi-user.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=${INSTALL_DIR}
Environment="PYTHONUNBUFFERED=1"
ExecStart=${VENV_DIR}/bin/python3 ${INSTALL_DIR}/main.py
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
    log "INFO" "Serviço criado: ${SERVICE_NAME}"
}

iniciar_servico() {
    log "STEP" "Iniciando serviço RRFS..."

    systemctl start "${SERVICE_NAME}" >> "$LOG_FILE" 2>&1 || true
    sleep 5

    if systemctl is-active "${SERVICE_NAME}" &>/dev/null; then
        log "INFO" "Serviço ativo! ✓"
    else
        log "WARN" "Serviço pode estar iniciando..."
        log "WARN" "Verifique: journalctl -u ${SERVICE_NAME} -f"
    fi
}

configuracao_inicial() {
    log "STEP" "Configuração inicial do sistema..."

    # UFW básico
    if command -v ufw &>/dev/null; then
        # Não resetar - apenas adicionar regra RRFS
        ufw allow "${PORTA}/tcp" comment 'RRFS Web' \
            >> "$LOG_FILE" 2>&1 || true

        # Garantir que UFW está ativo
        if ! ufw status | grep -q "Status: active"; then
            log "INFO" "Ativando UFW..."
            ufw default deny incoming >> "$LOG_FILE" 2>&1 || true
            ufw default allow outgoing >> "$LOG_FILE" 2>&1 || true
            echo "y" | ufw enable >> "$LOG_FILE" 2>&1 || true
        fi
        log "INFO" "UFW configurado (porta ${PORTA})"
    fi

    # Flatpak remote
    if command -v flatpak &>/dev/null; then
        flatpak remote-add --if-not-exists flathub \
            https://flathub.org/repo/flathub.flatpakrepo \
            >> "$LOG_FILE" 2>&1 || true
        log "INFO" "Flatpak Flathub configurado"
    fi

    # Criar configs iniciais apenas se não existirem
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

# ════════════════════════════════════════════════════════════
# REINSTALAÇÃO / ATUALIZAÇÃO
# ════════════════════════════════════════════════════════════

reinstalar() {
    log "STEP" "Iniciando reinstalação/atualização..."

    echo -e "\n  ${Y}[ATENÇÃO]${N} Os dados serão preservados."
    echo -e "  ${W}Continuar?${N}"
    read -rp "  (S/n): " CONFIRM
    if [[ "${CONFIRM,,}" == "n" ]]; then
        log "INFO" "Reinstalação cancelada"
        return
    fi

    # IMPORTANTE: Destravar sistema ANTES de tudo
    destravar_sistema

    # Parar serviço
    if systemctl is-active "${SERVICE_NAME}" &>/dev/null; then
        log "INFO" "Parando serviço..."
        systemctl stop "${SERVICE_NAME}" >> "$LOG_FILE" 2>&1
        sleep 3
    fi

    # Backup temporário de dados e venv
    local TMP_BACKUP="/tmp/rrfs_backup_$$"
    mkdir -p "${TMP_BACKUP}"

    if [[ -d "${DADOS_DIR}" ]]; then
        cp -r "${DADOS_DIR}" "${TMP_BACKUP}/"
        log "INFO" "Dados preservados"
    fi

    if [[ -d "${VENV_DIR}" ]] && \
       [[ -f "${VENV_DIR}/bin/python" ]]; then
        cp -r "${VENV_DIR}" "${TMP_BACKUP}/"
        log "INFO" "Venv preservado"
    fi

    # Remover instalação antiga (exceto backup)
    rm -rf "${INSTALL_DIR}"

    # Recriar estrutura
    criar_estrutura

    # Restaurar dados
    if [[ -d "${TMP_BACKUP}/dados" ]]; then
        cp -r "${TMP_BACKUP}/dados/." "${DADOS_DIR}/"
        log "INFO" "Dados restaurados"
    fi

    # Verificar venv
    if [[ -d "${TMP_BACKUP}/venv" ]]; then
        cp -r "${TMP_BACKUP}/venv" "${VENV_DIR}"
        log "INFO" "Venv restaurado"
    else
        criar_venv
    fi

    # Atualizar libs
    log "INFO" "Atualizando bibliotecas..."
    "${VENV_DIR}/bin/pip" install --upgrade \
        flask werkzeug requests psutil \
        schedule dnspython passlib \
        >> "$LOG_FILE" 2>&1 || true

    # Copiar novos arquivos
    copiar_arquivos

    # Recriar serviço
    criar_servico

    # Limpar backup
    rm -rf "${TMP_BACKUP}"

    # Reiniciar
    iniciar_servico

    log "INFO" "Reinstalação concluída! ✓"
}

# ════════════════════════════════════════════════════════════
# REPARAR INSTALAÇÃO
# ════════════════════════════════════════════════════════════

reparar() {
    log "STEP" "Reparando instalação..."

    # Destravar
    destravar_sistema

    # Parar serviço
    systemctl stop "${SERVICE_NAME}" 2>/dev/null || true

    # Recriar estrutura
    criar_estrutura

    # Verificar arquivos principais
    if [[ ! -f "${INSTALL_DIR}/main.py" ]]; then
        log "ERROR" "main.py ausente - execute reinstalação completa"
        return 1
    fi

    # Recriar __init__.py
    touch "${INSTALL_DIR}/modulos/__init__.py"

    # Verificar venv
    if [[ ! -f "${VENV_DIR}/bin/python" ]]; then
        log "INFO" "Recriando venv..."
        rm -rf "${VENV_DIR}"
        criar_venv
    fi

    # Recriar serviço
    criar_servico

    # Permissões
    chown -R root:root "${INSTALL_DIR}"
    chmod -R 755 "${INSTALL_DIR}"
    chmod 700 "${DADOS_DIR}"

    # Reiniciar
    iniciar_servico

    log "INFO" "Reparo concluído! ✓"
}

# ════════════════════════════════════════════════════════════
# DESINSTALAÇÃO
# ════════════════════════════════════════════════════════════

desinstalar() {
    local manter_dados="${1:-true}"

    log "STEP" "Iniciando desinstalação..."

    echo -e "\n  ${R}[ATENÇÃO]${N} Esta ação irá remover o RRFS Proteção OS."
    if [[ "$manter_dados" == "true" ]]; then
        echo -e "  ${Y}Os dados serão preservados em:${N}"
        echo -e "  ${W}/root/rrfs_dados_backup_[data]${N}"
    else
        echo -e "  ${R}TODOS os dados serão removidos permanentemente!${N}"
    fi
    echo ""
    read -rp "  Confirma? (s/N): " CONFIRM
    if [[ "${CONFIRM,,}" != "s" ]]; then
        log "INFO" "Desinstalação cancelada"
        return
    fi

    # Destravar sistema primeiro
    destravar_sistema

    # Parar e desabilitar serviço
    if systemctl is-active "${SERVICE_NAME}" &>/dev/null; then
        systemctl stop "${SERVICE_NAME}" \
            >> "$LOG_FILE" 2>&1 || true
        log "INFO" "Serviço parado"
    fi

    if systemctl is-enabled "${SERVICE_NAME}" &>/dev/null; then
        systemctl disable "${SERVICE_NAME}" \
            >> "$LOG_FILE" 2>&1 || true
        log "INFO" "Serviço desabilitado"
    fi

    # Remover service file
    if [[ -f "${SERVICE_FILE}" ]]; then
        rm -f "${SERVICE_FILE}"
        systemctl daemon-reload >> "$LOG_FILE" 2>&1 || true
        log "INFO" "Serviço removido"
    fi

    if [[ "$manter_dados" == "true" ]]; then
        # Backup dos dados
        local BACKUP_DADOS="/root/rrfs_dados_backup_$(date +%Y%m%d_%H%M%S)"
        if [[ -d "${DADOS_DIR}" ]]; then
            cp -r "${DADOS_DIR}" "${BACKUP_DADOS}"
            log "INFO" "Dados salvos em: ${BACKUP_DADOS}"
        fi

        # Remover instalação
        rm -rf "${INSTALL_DIR}"
        log "INFO" "Sistema removido (dados preservados)"

    else
        # Remover TUDO
        rm -rf "${INSTALL_DIR}"
        rm -rf /var/log/rrfs
        log "INFO" "Remoção completa"
    fi

    # Remover regra UFW
    ufw delete allow "${PORTA}/tcp" \
        >> "$LOG_FILE" 2>&1 || true

    # Remover crons
    rm -f /etc/cron.d/rrfs-* 2>/dev/null || true

    echo -e "\n  ${G}[✓] RRFS Proteção OS removido com sucesso!${N}\n"
}

# ════════════════════════════════════════════════════════════
# CONCLUSÃO
# ════════════════════════════════════════════════════════════

mostrar_conclusao() {
    local IP_LOCAL
    IP_LOCAL=$(hostname -I 2>/dev/null | \
        awk '{print $1}' || echo "localhost")

    echo ""
    echo -e "  ${G}╔══════════════════════════════════════╗${N}"
    echo -e "  ${G}║   RRFS Proteção OS - Instalado! ✓    ║${N}"
    echo -e "  ${G}╚══════════════════════════════════════╝${N}"
    echo ""
    echo -e "  ${W}🌐 Acesso à interface web:${N}"
    echo -e "  ${C}   http://localhost:${PORTA}${N}"
    echo -e "  ${C}   http://${IP_LOCAL}:${PORTA}${N}"
    echo ""
    echo -e "  ${W}🔑 Senha inicial:${N} senha do root do sistema"
    echo ""
    echo -e "  ${W}📋 Comandos úteis:${N}"
    echo -e "  ${Y}   systemctl status ${SERVICE_NAME}${N}"
    echo -e "  ${Y}   journalctl -u ${SERVICE_NAME} -f${N}"
    echo -e "  ${Y}   systemctl restart ${SERVICE_NAME}${N}"
    echo ""
    echo -e "  ${W}📁 Instalado em:${N} ${INSTALL_DIR}"
    echo -e "  ${W}📝 Log:${N} ${LOG_FILE}"
    echo ""
    echo -e "  ${B}🛡️  O sistema autônomo irá verificar a${N}"
    echo -e "  ${B}   segurança a cada 30 minutos.${N}"
    echo ""
}

# ════════════════════════════════════════════════════════════
# MAIN
# ════════════════════════════════════════════════════════════

main() {
    # Inicializar log
    mkdir -p "$(dirname "$LOG_FILE")"
    touch "$LOG_FILE"
    echo "=== Instalador RRFS iniciado em $(date) ===" \
        >> "$LOG_FILE"

    banner
    verificar_root
    verificar_debian
    verificar_python

    if detectar_instalacao; then
        # Já instalado
        echo -e "  ${Y}✓ RRFS Proteção OS já está instalado.${N}"
        menu_principal

        case "$OPCAO" in
            1)
                log "WARN" "Sistema já instalado. Use opção 2 para atualizar."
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
            5)
                reparar
                mostrar_conclusao
                ;;
            0)
                echo -e "\n  ${B}Saindo...${N}\n"
                exit 0
                ;;
            *)
                log "ERROR" "Opção inválida"
                exit 1
                ;;
        esac
    else
        # Não instalado
        menu_novo

        case "$OPCAO" in
            1)
                log "STEP" "=== INSTALAÇÃO RRFS Proteção OS ==="

                # Destravar sistema antes
                destravar_sistema

                # Instalação completa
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
                exit 1
                ;;
        esac
    fi
}

# Executar
main "$@"
