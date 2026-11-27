#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RRFS Proteção OS - Desktop/Notebook Debian
Interface web: localhost:2562
VERSÃO COMPLETA E CORRIGIDA
"""

import os
import sys
import json
import logging
import threading
import time
import subprocess
from datetime import datetime
from functools import wraps

try:
    import schedule
except ImportError:
    schedule = None

from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    redirect,
    url_for,
    session,
)

# ── Base dir ──────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ── Sys path ──────────────────────────────────────────────
sys.path.insert(0, BASE_DIR)

from modulos.utils           import executar_comando
from modulos.antivirus       import AntivirusManager
from modulos.selinux_manager import SELinuxManager
from modulos.firewall        import FirewallManager
from modulos.atualizacoes    import AtualizacoesManager
from modulos.dns_manager     import DNSManager
from modulos.sistema_lock    import SistemaLockManager
from modulos.flatpak_manager import FlatpakManager
from modulos.monitor_rede    import MonitorRedeManager
from modulos.autonomo        import SistemaAutonomo
from modulos.notificacoes    import NotificacoesManager
from modulos.logs_manager    import LogsManager
from modulos.servicos_manager import ServicosManager

# ════════════════════════════════════════════════════════
# LOGGING
# ════════════════════════════════════════════════════════

os.makedirs('/var/log/rrfs', exist_ok=True)
os.makedirs(os.path.join(BASE_DIR, 'dados'), exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format=(
        '%(asctime)s [%(name)s] '
        '%(levelname)s: %(message)s'
    ),
    handlers=[
        logging.FileHandler(
            '/var/log/rrfs/sistema.log'
        ),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger('RRFS')

# ════════════════════════════════════════════════════════
# FLASK APP
# ════════════════════════════════════════════════════════

app = Flask(
    __name__,
    template_folder=os.path.join(
        BASE_DIR, 'templates'
    ),
    static_folder=os.path.join(
        BASE_DIR, 'templates', 'static'
    ),
)

app.secret_key = os.urandom(32)
app.config['SESSION_COOKIE_SECURE']    = False
app.config['SESSION_COOKIE_HTTPONLY']  = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = 3600

# ════════════════════════════════════════════════════════
# INSTÂNCIAS
# ════════════════════════════════════════════════════════

av      = AntivirusManager(BASE_DIR)
selinux = SELinuxManager(BASE_DIR)
fw      = FirewallManager(BASE_DIR)
upd     = AtualizacoesManager(BASE_DIR)
dns     = DNSManager(BASE_DIR)
lock    = SistemaLockManager(BASE_DIR)
flatpak = FlatpakManager(BASE_DIR)
monrede = MonitorRedeManager(BASE_DIR)
notif   = NotificacoesManager(BASE_DIR)
logs_mgr = LogsManager(BASE_DIR)
servicos_mgr = ServicosManager(BASE_DIR)

# Sistema autônomo
autonomo = SistemaAutonomo(BASE_DIR, {
    'antivirus':    av,
    'selinux':      selinux,
    'firewall':     fw,
    'dns':          dns,
    'atualizacoes': upd,
    'lock':         lock,
    'notificacoes': notif,
    'logs':         logs_mgr,
    'servicos':     servicos_mgr,
})

# ════════════════════════════════════════════════════════
# AUTENTICAÇÃO
# ════════════════════════════════════════════════════════

def _verificar_via_shadow(senha: str) -> bool:
    try:
        with open('/etc/shadow', 'r') as f:
            for linha in f:
                linha = linha.strip()
                if not linha.startswith('root:'):
                    continue

                campos = linha.split(':')
                if len(campos) < 2:
                    return False

                hash_shadow = campos[1]

                if hash_shadow in ('*', '!', '!!', '', '!*'):
                    logger.warning("root sem senha ou bloqueado")
                    return False

                if hash_shadow.startswith('$y$') or \
                   hash_shadow.startswith('$gy$'):
                    return _verificar_yescrypt(senha, hash_shadow)

                return _verificar_crypt(senha, hash_shadow)

    except PermissionError:
        logger.warning("Sem permissão para ler /etc/shadow")
        return False
    except FileNotFoundError:
        logger.error("/etc/shadow não encontrado")
        return False
    except Exception as e:
        logger.error(f"_verificar_via_shadow: {e}")
        return False

    return False


def _verificar_crypt(senha: str, hash_shadow: str) -> bool:
    try:
        import crypt
        resultado = crypt.crypt(senha, hash_shadow)
        if resultado == hash_shadow:
            return True
    except ImportError:
        pass
    except Exception as e:
        logger.debug(f"crypt nativo: {e}")

    try:
        import ctypes
        import ctypes.util

        lib_name = ctypes.util.find_library('crypt')
        if lib_name:
            libcrypt = ctypes.CDLL(lib_name)
            libcrypt.crypt.restype  = ctypes.c_char_p
            libcrypt.crypt.argtypes = [
                ctypes.c_char_p,
                ctypes.c_char_p,
            ]
            resultado = libcrypt.crypt(
                senha.encode('utf-8'),
                hash_shadow.encode('utf-8'),
            )
            if resultado:
                return resultado.decode(
                    'utf-8', errors='replace'
                ) == hash_shadow
    except Exception as e:
        logger.debug(f"libcrypt ctypes: {e}")

    return False


def _verificar_yescrypt(senha: str, hash_shadow: str) -> bool:
    try:
        import ctypes
        import ctypes.util

        for lib in ['crypt', 'xcrypt']:
            lib_name = ctypes.util.find_library(lib)
            if not lib_name:
                continue
            try:
                libcrypt = ctypes.CDLL(lib_name)
                libcrypt.crypt.restype  = ctypes.c_char_p
                libcrypt.crypt.argtypes = [
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                ]
                resultado = libcrypt.crypt(
                    senha.encode('utf-8'),
                    hash_shadow.encode('utf-8'),
                )
                if resultado:
                    resultado_str = resultado.decode(
                        'utf-8', errors='replace'
                    )
                    if resultado_str == hash_shadow:
                        return True
            except Exception:
                continue
    except Exception as e:
        logger.debug(f"yescrypt libxcrypt: {e}")

    try:
        from passlib.hash import yescrypt as pw_yescrypt
        return pw_yescrypt.verify(senha, hash_shadow)
    except ImportError:
        pass
    except Exception as e:
        logger.debug(f"passlib yescrypt: {e}")

    return False


def verificar_senha_root(senha: str) -> bool:
    if not senha:
        return False

    logger.debug("Verificando senha root...")

    try:
        resultado = _verificar_via_shadow(senha)
        if resultado:
            logger.info("Login OK via shadow")
            return True
        logger.info("Senha incorreta (shadow)")
        return False
    except PermissionError:
        logger.warning("Sem acesso ao shadow")
    except Exception as e:
        logger.warning(f"Shadow falhou: {e}")

    if os.environ.get('RRFS_DEV') == '1':
        logger.warning("Modo dev: aceitando senha 'rrfs'")
        return senha == 'rrfs'

    logger.error("Autenticação falhou")
    return False


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('autenticado'):
            if request.is_json:
                return jsonify(
                    {'erro': 'Não autenticado'}
                ), 401
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


# ════════════════════════════════════════════════════════
# ROTAS - AUTENTICAÇÃO
# ════════════════════════════════════════════════════════

@app.route('/')
def index():
    if not session.get('autenticado'):
        return redirect(url_for('login'))
    return redirect(url_for('dashboard'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('autenticado'):
        return redirect(url_for('dashboard'))

    erro = None
    if request.method == 'POST':
        senha = request.form.get('senha', '')
        if verificar_senha_root(senha):
            session['autenticado'] = True
            session.permanent      = True
            logger.info("Login realizado com sucesso")
            return redirect(url_for('dashboard'))
        erro = 'Senha incorreta'
        logger.warning("Tentativa de login falhou")

    return render_template('login.html', erro=erro)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ════════════════════════════════════════════════════════
# ROTAS - DASHBOARD
# ════════════════════════════════════════════════════════

@app.route('/dashboard')
@login_required
def dashboard():
    try:
        status = _obter_status_geral()
        return render_template(
            'index.html',
            status=status,
            agora=datetime.now().strftime('%d/%m/%Y %H:%M'),
        )
    except Exception as e:
        logger.error(f"dashboard: {e}")
        return render_template(
            'index.html',
            status={},
            erro=str(e),
        )


def _obter_status_geral() -> dict:
    resultado = {}

    try:
        av_s = av.obter_status()
        resultado['antivirus'] = {
            'instalado':    av_s.get('instalado', False),
            'daemon_ativo': av_s.get('daemon_ativo', False),
            'scan_ativo':   av_s.get('scan_ativo', False),
            'quarentena':   av_s.get('quarentena_total', 0),
            'versao':       av_s.get('versao_clamav', '--'),
            'ultima_atualizacao': av_s.get('ultima_atualizacao', '--'),
            'ultimo_scan':  av_s.get('ultimo_scan_diario', '--'),
        }
    except Exception as e:
        logger.error(f"status antivirus: {e}")
        resultado['antivirus'] = {'instalado': False}

    try:
        fw_s = fw.obter_status()
        resultado['firewall'] = {
            'ativo':            fw_s.get('ativo', False),
            'politica_entrada': fw_s.get('politica_entrada', 'deny'),
            'politica_saida':   fw_s.get('politica_saida', 'allow'),
            'total_regras':     len(fw_s.get('regras', [])),
            'log_nivel':        fw_s.get('log_nivel', 'low'),
        }
    except Exception as e:
        logger.error(f"status firewall: {e}")
        resultado['firewall'] = {'ativo': False}

    try:
        aa_s = selinux.obter_status()
        resultado['selinux'] = {
            'ativo':          aa_s.get('ativo', False),
            'motor':          aa_s.get('motor', '--'),
            'modo':           aa_s.get('modo', '--'),
            'perfis_enforce': aa_s.get('perfis_enforce', 0),
        }
    except Exception as e:
        logger.error(f"status selinux: {e}")
        resultado['selinux'] = {'ativo': False}

    try:
        lk_s = lock.obter_status()
        resultado['lock'] = {
            'travado':  lk_s.get('travado', False),
            'operando': lk_s.get('operando', False),
            'ultimo_travamento': lk_s.get('ultimo_travamento', '--'),
        }
    except Exception as e:
        logger.error(f"status lock: {e}")
        resultado['lock'] = {'travado': False}

    try:
        dns_s = dns.obter_status()
        resultado['dns'] = {
            'configurado':  dns_s.get('configurado', False),
            'dns_nome':     dns_s.get('dns_nome', '--'),
            'dns_primario': dns_s.get('dns_primario', '--'),
            'consistente':  dns_s.get('consistente', False),
            'travado':      dns_s.get('travado', False),
        }
    except Exception as e:
        logger.error(f"status dns: {e}")
        resultado['dns'] = {'configurado': False}

    try:
        fp_s = flatpak.obter_status()
        resultado['flatpak'] = {
            'instalado':   fp_s.get('instalado', False),
            'total_apps':  fp_s.get('total_apps', 0),
            'atualizando': fp_s.get('atualizando', False),
        }
    except Exception as e:
        logger.error(f"status flatpak: {e}")
        resultado['flatpak'] = {'instalado': False}

    try:
        upd_s = upd.obter_status()
        resultado['atualizacoes'] = {
            'atualizando':    upd_s.get('atualizando', False),
            'ultimo_debian':  upd_s.get('ultimo_debian', '--'),
            'ultimo_flatpak': upd_s.get('ultimo_flatpak', '--'),
            'pendentes':      len(upd_s.get('pendentes_debian', [])),
        }
    except Exception as e:
        logger.error(f"status atualizacoes: {e}")
        resultado['atualizacoes'] = {'atualizando': False}

    try:
        rede_s = monrede.obter_status()
        resultado['rede'] = {
            'interfaces':   rede_s.get('interfaces', []),
            'conexoes':     rede_s.get('conexoes', {}),
            'trafico':      rede_s.get('trafico', {}),
            'velocidade':   rede_s.get('velocidade', {}),
            'total_rx_mb':  round(rede_s.get('total_rx', 0) / 1024 / 1024, 2),
            'total_tx_mb':  round(rede_s.get('total_tx', 0) / 1024 / 1024, 2),
        }
    except Exception as e:
        logger.error(f"status rede: {e}")
        resultado['rede'] = {'interfaces': []}

    try:
        auto_s = autonomo.obter_status()
        resultado['autonomo'] = {
            'executando':         auto_s.get('executando', False),
            'ultima_verificacao': auto_s.get('ultima_verificacao', '--'),
            'alertas_pendentes':  auto_s.get('alertas_pendentes', []),
            'ssd_detectado':      auto_s.get('ssd_detectado', False),
            'trim_habilitado':    auto_s.get('trim_habilitado', False),
        }
    except Exception as e:
        logger.error(f"status autonomo: {e}")
        resultado['autonomo'] = {'executando': False}

    return resultado


@app.route('/api/dashboard/status')
@login_required
def api_dashboard_status():
    return jsonify(_obter_status_geral())


# ════════════════════════════════════════════════════════
# ROTAS - ANTIVÍRUS
# ════════════════════════════════════════════════════════

@app.route('/antivirus')
@login_required
def pagina_antivirus():
    return render_template('antivirus.html', status=av.obter_status())

@app.route('/api/antivirus/status')
@login_required
def api_av_status():
    return jsonify(av.obter_status())

@app.route('/api/antivirus/instalar', methods=['POST'])
@login_required
def api_av_instalar():
    return jsonify(av.instalar())

@app.route('/api/antivirus/atualizar', methods=['POST'])
@login_required
def api_av_atualizar():
    return jsonify(av.atualizar_banco())

@app.route('/api/antivirus/scan', methods=['POST'])
@login_required
def api_av_scan():
    dados   = request.get_json() or {}
    tipo    = dados.get('tipo', 'rapido')
    caminho = dados.get('caminho', '/home')
    return jsonify(av.iniciar_scan(caminho, tipo))

@app.route('/api/antivirus/scan/status')
@login_required
def api_av_scan_status():
    return jsonify(av.status_scan())

@app.route('/api/antivirus/scan/parar', methods=['POST'])
@login_required
def api_av_scan_parar():
    return jsonify(av.parar_scan())

@app.route('/api/antivirus/quarentena')
@login_required
def api_av_quarentena():
    return jsonify(av.listar_quarentena())

@app.route('/api/antivirus/quarentena/restaurar', methods=['POST'])
@login_required
def api_av_restaurar():
    dados = request.get_json() or {}
    rid   = dados.get('id', '')
    return jsonify(av.restaurar_quarentena(rid))

@app.route('/api/antivirus/quarentena/remover', methods=['POST'])
@login_required
def api_av_remover():
    dados = request.get_json() or {}
    rid   = dados.get('id', '')
    return jsonify(av.remover_quarentena(rid))

@app.route('/api/antivirus/protecao', methods=['POST'])
@login_required
def api_av_protecao():
    dados = request.get_json() or {}
    ativo = dados.get('ativo', False)
    return jsonify(av.configurar_protecao_tempo_real(ativo))


# ════════════════════════════════════════════════════════
# ROTAS - FIREWALL
# ════════════════════════════════════════════════════════

@app.route('/firewall')
@login_required
def pagina_firewall():
    status = fw.obter_status()
    status['interfaces'] = fw.listar_interfaces()
    return render_template('firewall.html', status=status)

@app.route('/api/firewall/status')
@login_required
def api_fw_status():
    return jsonify(fw.obter_status())

@app.route('/api/firewall/ativar', methods=['POST'])
@login_required
def api_fw_ativar():
    return jsonify(fw.ativar())

@app.route('/api/firewall/desativar', methods=['POST'])
@login_required
def api_fw_desativar():
    return jsonify(fw.desativar())

@app.route('/api/firewall/recarregar', methods=['POST'])
@login_required
def api_fw_recarregar():
    return jsonify(fw.recarregar())

@app.route('/api/firewall/resetar', methods=['POST'])
@login_required
def api_fw_resetar():
    return jsonify(fw.resetar())

@app.route('/api/firewall/politicas', methods=['POST'])
@login_required
def api_fw_politicas():
    dados = request.get_json() or {}
    return jsonify(
        fw.definir_politicas(
            entrada=dados.get('entrada', 'deny'),
            saida=dados.get('saida',    'allow'),
            forward=dados.get('forward', 'deny'),
            log=dados.get('log',        'low'),
        )
    )

@app.route('/api/firewall/regra/adicionar', methods=['POST'])
@login_required
def api_fw_adicionar():
    dados = request.get_json() or {}
    return jsonify(fw.adicionar_regra(dados))

@app.route('/api/firewall/regra/remover/numero', methods=['POST'])
@login_required
def api_fw_remover_numero():
    dados  = request.get_json() or {}
    numero = dados.get('numero', 0)
    try:
        numero = int(numero)
    except Exception:
        return jsonify({'sucesso': False, 'erro': 'Número inválido'})
    return jsonify(fw.remover_regra_numero(numero))

@app.route('/api/firewall/regra/remover/id', methods=['POST'])
@login_required
def api_fw_remover_id():
    dados = request.get_json() or {}
    rid   = dados.get('id', '')
    return jsonify(fw.remover_regra_id(rid))

@app.route('/api/firewall/regras')
@login_required
def api_fw_regras():
    return jsonify(fw.listar_regras())

@app.route('/api/firewall/regras/salvas')
@login_required
def api_fw_regras_salvas():
    return jsonify(fw.listar_regras_salvas())

@app.route('/api/firewall/interfaces')
@login_required
def api_fw_interfaces():
    return jsonify(fw.listar_interfaces())

@app.route('/api/firewall/servicos')
@login_required
def api_fw_servicos():
    return jsonify(fw.listar_servicos())

@app.route('/api/firewall/log')
@login_required
def api_fw_log():
    linhas = request.args.get('linhas', 50, type=int)
    return jsonify(fw.obter_log(linhas))

@app.route('/api/firewall/perfil/salvar', methods=['POST'])
@login_required
def api_fw_perfil_salvar():
    dados = request.get_json() or {}
    nome  = dados.get('nome', '')
    return jsonify(fw.salvar_perfil(nome))

@app.route('/api/firewall/perfil/carregar', methods=['POST'])
@login_required
def api_fw_perfil_carregar():
    dados = request.get_json() or {}
    nome  = dados.get('nome', '')
    return jsonify(fw.carregar_perfil(nome))

@app.route('/api/firewall/perfil/remover', methods=['POST'])
@login_required
def api_fw_perfil_remover():
    dados = request.get_json() or {}
    nome  = dados.get('nome', '')
    return jsonify(fw.remover_perfil(nome))

@app.route('/api/firewall/perfis')
@login_required
def api_fw_perfis():
    return jsonify(fw.listar_perfis())


# ════════════════════════════════════════════════════════
# ROTAS - SELINUX / APPARMOR
# ════════════════════════════════════════════════════════

@app.route('/selinux')
@login_required
def pagina_selinux():
    return render_template('selinux.html', status=selinux.obter_status())

@app.route('/api/selinux/status')
@login_required
def api_selinux_status():
    return jsonify(selinux.obter_status())

@app.route('/api/selinux/ativar', methods=['POST'])
@login_required
def api_selinux_ativar():
    return jsonify(selinux.ativar())

@app.route('/api/selinux/desativar', methods=['POST'])
@login_required
def api_selinux_desativar():
    return jsonify(selinux.desativar())

@app.route('/api/selinux/perfil', methods=['POST'])
@login_required
def api_selinux_perfil():
    dados  = request.get_json() or {}
    perfil = dados.get('perfil', '')
    acao   = dados.get('acao', 'enforce')
    return jsonify(selinux.gerenciar_perfil(perfil, acao))


# ════════════════════════════════════════════════════════
# ROTAS - ATUALIZAÇÕES
# ════════════════════════════════════════════════════════

@app.route('/atualizacoes')
@login_required
def pagina_atualizacoes():
    return render_template('atualizacoes.html', status=upd.obter_status())

@app.route('/api/atualizacoes/status')
@login_required
def api_upd_status():
    return jsonify(upd.obter_status())

@app.route('/api/atualizacoes/debian', methods=['POST'])
@login_required
def api_upd_debian():
    return jsonify(upd.atualizar_debian(callback_destravar=lock.callback_atualizacao))

@app.route('/api/atualizacoes/flatpak', methods=['POST'])
@login_required
def api_upd_flatpak():
    return jsonify(upd.atualizar_flatpak())

@app.route('/api/atualizacoes/status_live')
@login_required
def api_upd_status_live():
    return jsonify(upd.status_atualizacao())

@app.route('/api/atualizacoes/configurar', methods=['POST'])
@login_required
def api_upd_configurar():
    dados        = request.get_json() or {}
    auto_debian  = dados.get('auto_debian',  True)
    auto_flatpak = dados.get('auto_flatpak', True)
    intervalo    = dados.get('intervalo_h',  24)
    return jsonify(upd.configurar_auto(auto_debian, auto_flatpak, intervalo))


# ════════════════════════════════════════════════════════
# ROTAS - DNS
# ════════════════════════════════════════════════════════

@app.route('/dns')
@login_required
def pagina_dns():
    return render_template('dns.html', status=dns.obter_status())

@app.route('/api/dns/status')
@login_required
def api_dns_status():
    return jsonify(dns.obter_status())

@app.route('/api/dns/configurar', methods=['POST'])
@login_required
def api_dns_configurar():
    dados    = request.get_json() or {}
    preset   = dados.get('preset')
    dns1     = dados.get('dns_primario')
    dns2     = dados.get('dns_secundario')
    proteger = dados.get('proteger', True)
    return jsonify(dns.configurar(preset, dns1, dns2, proteger))

@app.route('/api/dns/verificar', methods=['POST'])
@login_required
def api_dns_verificar():
    return jsonify(dns.verificar_e_corrigir())

@app.route('/api/dns/presets')
@login_required
def api_dns_presets():
    return jsonify(dns.listar_presets())


# ════════════════════════════════════════════════════════
# ROTAS - SISTEMA LOCK
# ════════════════════════════════════════════════════════

@app.route('/sistema')
@login_required
def pagina_sistema():
    return render_template('sistema.html', status=lock.obter_status())

@app.route('/api/sistema/status')
@login_required
def api_lock_status():
    return jsonify(lock.obter_status())

@app.route('/api/sistema/travar', methods=['POST'])
@login_required
def api_lock_travar():
    return jsonify(lock.travar())

@app.route('/api/sistema/destravar', methods=['POST'])
@login_required
def api_lock_destravar():
    return jsonify(lock.destravar())


# ════════════════════════════════════════════════════════
# ROTAS - FLATPAK
# ════════════════════════════════════════════════════════

@app.route('/flatpak')
@login_required
def pagina_flatpak():
    return render_template('flatpak.html', status=flatpak.obter_status())

@app.route('/api/flatpak/status')
@login_required
def api_flatpak_status():
    return jsonify(flatpak.obter_status())

@app.route('/api/flatpak/atualizar', methods=['POST'])
@login_required
def api_flatpak_atualizar():
    return jsonify(flatpak.atualizar_todos())

@app.route('/api/flatpak/atualizar/usuario', methods=['POST'])
@login_required
def api_flatpak_usuario():
    dados   = request.get_json() or {}
    usuario = dados.get('usuario', '')
    if not usuario:
        return jsonify({'sucesso': False, 'erro': 'Informe o usuário'})
    return jsonify(flatpak.atualizar_usuario(usuario))


# ════════════════════════════════════════════════════════
# ROTAS - MONITOR DE REDE
# ════════════════════════════════════════════════════════

@app.route('/rede')
@login_required
def pagina_rede():
    return render_template('rede.html', status=monrede.obter_status())

@app.route('/api/rede/status')
@login_required
def api_rede_status():
    return jsonify(monrede.obter_status())

@app.route('/api/rede/resetar', methods=['POST'])
@login_required
def api_rede_resetar():
    return jsonify(monrede.resetar_contadores())


# ════════════════════════════════════════════════════════
# ROTAS - LOGS
# ════════════════════════════════════════════════════════

@app.route('/logs')
@login_required
def pagina_logs():
    return render_template('logs.html', status=logs_mgr.obter_status())

@app.route('/api/logs/status')
@login_required
def api_logs_status():
    return jsonify(logs_mgr.obter_status())

@app.route('/api/logs/ler')
@login_required
def api_logs_ler():
    path = request.args.get('path', '')
    linhas = request.args.get('linhas', 200, type=int)
    return jsonify(logs_mgr.ler_log(path, linhas))

@app.route('/api/logs/renomear', methods=['POST'])
@login_required
def api_logs_renomear():
    dados = request.get_json() or {}
    path = dados.get('path', '')
    return jsonify(logs_mgr.renomear_log_com_erro(path))

@app.route('/api/logs/limpar', methods=['POST'])
@login_required
def api_logs_limpar():
    dados = request.get_json() or {}
    path = dados.get('path', '')
    return jsonify(logs_mgr.limpar_log(path))


# ════════════════════════════════════════════════════════
# ROTAS - SERVIÇOS
# ════════════════════════════════════════════════════════

@app.route('/servicos')
@login_required
def pagina_servicos():
    return render_template('servicos.html', status=servicos_mgr.obter_status())

@app.route('/api/servicos/status')
@login_required
def api_servicos_status():
    return jsonify(servicos_mgr.obter_status())

@app.route('/api/servicos/buscar')
@login_required
def api_servicos_buscar():
    termo = request.args.get('termo', '')
    return jsonify(servicos_mgr.buscar_servico(termo))

@app.route('/api/servicos/iniciar', methods=['POST'])
@login_required
def api_servicos_iniciar():
    dados = request.get_json() or {}
    nome = dados.get('nome', '')
    return jsonify(servicos_mgr.iniciar_servico(nome))

@app.route('/api/servicos/parar', methods=['POST'])
@login_required
def api_servicos_parar():
    dados = request.get_json() or {}
    nome = dados.get('nome', '')
    return jsonify(servicos_mgr.parar_servico(nome))

@app.route('/api/servicos/reiniciar', methods=['POST'])
@login_required
def api_servicos_reiniciar():
    dados = request.get_json() or {}
    nome = dados.get('nome', '')
    return jsonify(servicos_mgr.reiniciar_servico(nome))


# ════════════════════════════════════════════════════════
# ROTAS - SISTEMA AUTÔNOMO
# ════════════════════════════════════════════════════════

@app.route('/autonomo')
@login_required
def pagina_autonomo():
    return render_template('autonomo.html', status=autonomo.obter_status())

@app.route('/api/autonomo/status')
@login_required
def api_autonomo_status():
    return jsonify(autonomo.obter_status())

@app.route('/api/autonomo/verificar', methods=['POST'])
@login_required
def api_autonomo_verificar():
    return jsonify(autonomo.verificar_e_corrigir())


# ════════════════════════════════════════════════════════
# AGENDAMENTO
# ════════════════════════════════════════════════════════

def _agendar_tarefas():
    if schedule is None:
        logger.warning("schedule não instalado - agendamento desabilitado")
        return

    def _verificar_dns():
        try:
            dns.verificar_e_corrigir()
        except Exception as e:
            logger.error(f"schedule dns: {e}")

    def _atualizar_flatpak_auto():
        try:
            if upd._config.get('auto_flatpak', True):
                logger.info("Auto-update Flatpak...")
                flatpak.atualizar_todos()
        except Exception as e:
            logger.error(f"schedule flatpak: {e}")

    def _atualizar_debian_auto():
        try:
            if upd._config.get('auto_debian', True):
                logger.info("Auto-update Debian...")
                upd.atualizar_debian(callback_destravar=lock.callback_atualizacao)
        except Exception as e:
            logger.error(f"schedule debian: {e}")

    def _verificacao_autonoma():
        try:
            autonomo.verificar_e_corrigir()
        except Exception as e:
            logger.error(f"schedule autonomo: {e}")

    def _monitorar_servicos():
        try:
            servicos_mgr.verificar_servicos_criticos()
        except Exception as e:
            logger.error(f"schedule servicos: {e}")

    def _monitorar_logs():
        try:
            logs_mgr.monitorar_logs()
        except Exception as e:
            logger.error(f"schedule logs: {e}")

    # Schedules
    schedule.every(5).minutes.do(_verificar_dns)
    schedule.every(30).minutes.do(_verificacao_autonoma)
    schedule.every(15).minutes.do(_monitorar_servicos)
    schedule.every().hour.do(_monitorar_logs)
    schedule.every().day.at("04:00").do(_atualizar_flatpak_auto)
    schedule.every().day.at("03:00").do(_atualizar_debian_auto)

    def _loop():
        logger.info("Agendador iniciado")
        while True:
            try:
                schedule.run_pending()
            except Exception as e:
                logger.error(f"schedule loop: {e}")
            time.sleep(60)

    threading.Thread(target=_loop, daemon=True).start()
    logger.info("Agendamento configurado")


# ════════════════════════════════════════════════════════
# INICIALIZAÇÃO
# ════════════════════════════════════════════════════════

def _inicializar_sistema():
    try:
        dirs = [
            os.path.join(BASE_DIR, 'dados'),
            os.path.join(BASE_DIR, 'dados', 'quarentena'),
            os.path.join(BASE_DIR, 'dados', 'logs'),
            '/var/log/rrfs',
        ]
        for d in dirs:
            os.makedirs(d, exist_ok=True)

        try:
            dns.verificar_e_corrigir()
        except Exception as e:
            logger.warning(f"DNS init: {e}")

        try:
            autonomo.iniciar_monitoramento()
            logger.info("Sistema autônomo iniciado")
        except Exception as e:
            logger.error(f"Autonomo init: {e}")

        try:
            resultado = autonomo.verificar_e_corrigir()
            if resultado.get('alertas'):
                logger.warning(
                    f"{len(resultado['alertas'])} alerta(s) detectado(s)"
                )
        except Exception as e:
            logger.error(f"Verificação inicial: {e}")

        logger.info("Sistema inicializado!")

    except Exception as e:
        logger.error(f"_inicializar_sistema: {e}")


# ════════════════════════════════════════════════════════
# MAIN
# ════════════════════════════════════════════════════════

def main():
    logger.info("=" * 52)
    logger.info("  RRFS Proteção OS - Iniciando")
    logger.info(f"  Base  : {BASE_DIR}")
    logger.info("  Porta : 2562")
    logger.info("  Acesso: http://localhost:2562")
    logger.info("=" * 52)

    _inicializar_sistema()
    _agendar_tarefas()

    app.run(
        host='0.0.0.0',
        port=2562,
        debug=False,
        threaded=True,
        use_reloader=False,
    )


if __name__ == '__main__':
    main()
