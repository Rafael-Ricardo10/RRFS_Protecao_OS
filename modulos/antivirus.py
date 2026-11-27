#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Antivírus ClamAV - RRFS Proteção OS
Adaptado para Desktop/Notebook Debian
Scan inteligente + quarentena + proteção tempo real
"""

import os
import re
import json
import time
import shutil
import hashlib
import logging
import subprocess
import threading
from datetime import datetime
from pathlib import Path

from modulos.utils import (
    executar_comando,
    obter_usuarios_sistema,
    formatar_tamanho,
    ram_total_mb,
    em_bateria,
    salvar_json,
)

logger = logging.getLogger('RRFS.Antivirus')


class AntivirusManager:

    def __init__(self, base_dir: str):
        self.base_dir     = base_dir
        self._cfg_path    = os.path.join(
            base_dir, 'dados', 'av_config.json'
        )
        self._hashes_path = os.path.join(
            base_dir, 'dados', 'av_hashes.json'
        )
        self._q_path      = os.path.join(
            base_dir, 'dados', 'quarentena'
        )
        self._scan_ativo  = False
        self._scan_info: dict = {}
        self._proc        = None
        self._ameacas_novas = 0
        self._lock        = threading.Lock()
        self._config      = self._carregar_config()

        os.makedirs(self._q_path, exist_ok=True)
        os.makedirs(
            os.path.dirname(self._cfg_path),
            exist_ok=True
        )

    # ── Config ────────────────────────────────────────────

    def _carregar_config(self) -> dict:
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"av carregar_config: {e}")

        # Padrão desktop: escaneia homes dos usuários
        return {
            'instalado':           False,
            # clamd usa ~1,2 GB de RAM: só ligado por padrão com >= 6 GB
            'protecao_tempo_real': ram_total_mb() >= 6000,
            'scan_diario_dirs':    [
                '/tmp', '/var/tmp',
                '/home', '/root',
            ],
            'scan_semanal':        True,
            'ultimo_scan_completo': '',
            'ultimo_scan_diario':   '',
            'ultimo_update_db':     '',
        }

    def _salvar_config(self):
        salvar_json(self._cfg_path, self._config)

    # ── Status ────────────────────────────────────────────

    def obter_status(self) -> dict:
        try:
            instalado  = self._clamav_instalado()
            db_info    = self._info_banco_virus()
            quarentena = self.listar_quarentena()

            daemon_ativo    = False
            freshclam_ativo = False

            if instalado:
                r = executar_comando(
                    'systemctl is-active clamav-daemon '
                    '2>/dev/null',
                    timeout=5
                )
                daemon_ativo = (
                    r['sucesso'] and
                    'active' in r.get('saida', '')
                )
                r2 = executar_comando(
                    'systemctl is-active '
                    'clamav-freshclam 2>/dev/null',
                    timeout=5
                )
                freshclam_ativo = (
                    r2['sucesso'] and
                    'active' in r2.get('saida', '')
                )

            return {
                'instalado':           instalado,
                'daemon_ativo':        daemon_ativo,
                'freshclam_ativo':     freshclam_ativo,
                'protecao_tempo_real': self._config.get(
                    'protecao_tempo_real', False
                ),
                'versao_clamav':       db_info.get(
                    'versao', '--'
                ),
                'banco_virus':         db_info.get(
                    'banco', '--'
                ),
                'ultima_atualizacao':  db_info.get(
                    'data_atualizacao', '--'
                ),
                'assinaturas':         db_info.get(
                    'assinaturas', 0
                ),
                'quarentena_total':    len(quarentena),
                'quarentena':          quarentena[:10],
                'scan_ativo':          self._scan_ativo,
                'scan_info':           self._scan_info,
                'scan_diario_dirs':    self._config.get(
                    'scan_diario_dirs', []
                ),
                'ultimo_scan_completo': self._config.get(
                    'ultimo_scan_completo', '--'
                ),
                'ultimo_scan_diario':  self._config.get(
                    'ultimo_scan_diario', '--'
                ),
                'ultimo_update_db':    self._config.get(
                    'ultimo_update_db', '--'
                ),
                'timestamp':           datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"av obter_status: {e}")
            return {
                'instalado': False,
                'scan_ativo': False,
                'erro': str(e)
            }

    def _clamav_instalado(self) -> bool:
        r = executar_comando(
            'which clamscan 2>/dev/null', timeout=5
        )
        return r['sucesso']

    def _info_banco_virus(self) -> dict:
        try:
            r = executar_comando(
                'sigtool --info /var/lib/clamav/main.cvd '
                '2>/dev/null || '
                'sigtool --info /var/lib/clamav/main.cld '
                '2>/dev/null',
                timeout=10
            )
            info = {
                'versao':          '--',
                'banco':           '--',
                'assinaturas':     0,
                'data_atualizacao': '--',
            }
            if r['sucesso'] and r['saida']:
                for linha in r['saida'].splitlines():
                    ll = linha.lower()
                    if 'signatures' in ll:
                        m = re.search(r'\d+', linha)
                        if m:
                            info['assinaturas'] = int(
                                m.group()
                            )
                    if 'version' in ll:
                        m = re.search(r'[\d.]+', linha)
                        if m:
                            info['versao'] = m.group()
                    if 'build time' in ll or 'date' in ll:
                        info['data_atualizacao'] = \
                            linha.split(':', 1)[-1].strip()

            rv = executar_comando(
                'clamscan --version 2>/dev/null',
                timeout=5
            )
            if rv['sucesso']:
                info['banco'] = (
                    rv['saida'].split('\n')[0]
                )
            return info
        except Exception as e:
            logger.error(f"av _info_banco: {e}")
            return {}

    # ════════════════════════════════════════════════════
    # INSTALAR
    # ════════════════════════════════════════════════════

    def instalar(self) -> dict:
        try:
            r = executar_comando(
                ['apt-get', 'install', '-y',
                 'clamav', 'clamav-daemon',
                 'clamav-freshclam', 'clamav-base'],
                timeout=900
            )
            if not r['sucesso']:
                dica = ''
                if 'not permitted' in (r.get('erro', '') + r.get('saida', '')).lower():
                    dica = ' (sistema travado: destrave em "Sistema" e tente de novo)'
                return {
                    'sucesso': False,
                    'erro': 'Falha ao instalar ClamAV' + dica
                }

            usar_daemon = ram_total_mb() >= 6000

            for svc in ['clamav-freshclam', 'clamav-daemon']:
                executar_comando(['systemctl', 'stop', svc], timeout=30)
            time.sleep(2)

            self._criar_diretorios()
            self._corrigir_permissoes()
            self._ajustar_apparmor()
            self._configurar_systemd_overrides()
            self._configurar_freshclam()
            self._configurar_daemon()
            executar_comando(['systemctl', 'daemon-reload'], timeout=20)

            r2 = self.atualizar_banco()

            executar_comando(
                ['systemctl', 'enable', '--now', 'clamav-freshclam'],
                timeout=30
            )
            if usar_daemon:
                executar_comando(
                    ['systemctl', 'enable', '--now', 'clamav-daemon'],
                    timeout=60
                )
            else:
                executar_comando(
                    ['systemctl', 'disable', '--now', 'clamav-daemon'],
                    timeout=30
                )

            self._config['instalado'] = True
            self._config['protecao_tempo_real'] = usar_daemon
            self._salvar_config()
            self._configurar_cron()   # remove cron legado

            return {
                'sucesso': True,
                'mensagem': (
                    'ClamAV instalado e configurado!' if usar_daemon else
                    'ClamAV instalado (modo econômico: pouca RAM, '
                    'sem daemon residente).'
                ),
                'banco': r2.get('mensagem', '')
            }
        except Exception as e:
            logger.error(f"av instalar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ── Setup interno ─────────────────────────────────────

    def _configurar_tmpfiles(self):
        """
        REMOVIDO: antes sobrescrevia /usr/lib/tmpfiles.d/clamav.conf
        (arquivo do pacote). RuntimeDirectory nos overrides já cuida
        de /run/clamav.
        """
        return

    def _configurar_systemd_overrides(self):
        try:
            conteudo = (
                '[Service]\n'
                'RuntimeDirectory=clamav\n'
                'RuntimeDirectoryMode=0755\n'
                # freshclam e clamd compartilham /run/clamav: parar um
                # não pode apagar a pasta do outro
                'RuntimeDirectoryPreserve=yes\n'
            )
            for svc in ('clamav-freshclam', 'clamav-daemon'):
                path = f'/etc/systemd/system/{svc}.service.d/rrfs.conf'
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, 'w') as f:
                    f.write(conteudo)
        except Exception as e:
            logger.error(f"av _configurar_systemd_overrides: {e}")

    def _criar_diretorios(self):
        for d in ['/run/clamav', '/var/log/clamav',
                  '/var/lib/clamav', self._q_path]:
            try:
                os.makedirs(d, exist_ok=True)
            except Exception as e:
                logger.error(f"av criar dir {d}: {e}")

    def _corrigir_permissoes(self):
        for c in (
            ['chown', 'clamav:clamav', '/run/clamav'],
            ['chmod', '755', '/run/clamav'],
            ['chown', '-R', 'clamav:clamav', '/var/log/clamav'],
            ['chown', '-R', 'clamav:clamav', '/var/lib/clamav'],
        ):
            executar_comando(c, timeout=30)

    def _ajustar_apparmor(self):
        try:
            os.makedirs('/etc/apparmor.d/local', exist_ok=True)
            perfis = {
                '/etc/apparmor.d/local/usr.bin.freshclam': (
                    '# RRFS\n'
                    '/run/clamav/ rw,\n'
                    '/run/clamav/** rw,\n'
                ),
                '/etc/apparmor.d/local/usr.sbin.clamd': (
                    '# RRFS\n'
                    '/run/clamav/ rw,\n'
                    '/run/clamav/** rw,\n'
                    f'{self._q_path}/ rw,\n'
                    f'{self._q_path}/** rw,\n'
                    '/home/ r,\n'
                    '/home/** r,\n'
                    '/root/ r,\n'
                    '/root/** r,\n'
                    '/tmp/ r,\n'
                    '/tmp/** r,\n'
                    '/var/tmp/ r,\n'
                    '/var/tmp/** r,\n'
                ),
            }
            for arq, conteudo in perfis.items():
                with open(arq, 'w') as f:
                    f.write(conteudo)
            for perfil in ['/etc/apparmor.d/usr.bin.freshclam',
                           '/etc/apparmor.d/usr.sbin.clamd']:
                if os.path.exists(perfil):
                    executar_comando(
                        ['apparmor_parser', '-r', perfil], timeout=30
                    )
        except Exception as e:
            logger.error(f"av _ajustar_apparmor: {e}")

    def _configurar_freshclam(self):
        try:
            conf = """\
# RRFS Proteção OS - ClamAV Freshclam
DatabaseOwner clamav
UpdateLogFile /var/log/clamav/freshclam.log
LogVerbose false
LogSyslog false
LogFileMaxSize 2M
LogTime true
PidFile /run/clamav/freshclam.pid
DatabaseDirectory /var/lib/clamav
DatabaseMirror database.clamav.net
NotifyClamd /etc/clamav/clamd.conf
Checks 12
ConnectTimeout 30
ReceiveTimeout 300
Bytecode true
"""
            with open('/etc/clamav/freshclam.conf', 'w') as f:
                f.write(conf)
            os.chmod('/etc/clamav/freshclam.conf', 0o644)
        except Exception as e:
            logger.error(f"av _configurar_freshclam: {e}")

    # Caminhos que o clamd nunca precisa varrer
    _EXCLUIR = [
        r'^/proc($|/)', r'^/sys($|/)', r'^/dev($|/)', r'^/run($|/)',
        r'^/snap($|/)',
        r'^/var/lib/libvirt($|/)', r'^/var/lib/containers($|/)',
        r'^/var/lib/clamav($|/)', r'^/var/lib/flatpak/repo($|/)',
        r'/\.cache($|/)', r'/\.local/share/containers($|/)',
        r'/\.local/share/flatpak/repo($|/)', r'/\.local/share/Trash($|/)',
    ]

    def _configurar_daemon(self):
        try:
            excl = '\n'.join(f'ExcludePath {x}' for x in self._EXCLUIR)
            conf = f"""\
# RRFS Proteção OS - ClamAV Daemon
LocalSocket /run/clamav/clamd.ctl
LocalSocketGroup clamav
LocalSocketMode 660
FixStaleSocket true
MaxConnectionQueueLength 30
LogFile /var/log/clamav/clamav.log
LogFileMaxSize 2M
LogTime true
PidFile /run/clamav/clamd.pid
DatabaseDirectory /var/lib/clamav
SelfCheck 600
User clamav
AllowSupplementaryGroups true
ScanPE true
ScanELF true
ScanOLE2 true
ScanPDF true
ScanHTML true
ScanMail true
ScanArchive true
MaxScanSize 200M
MaxFileSize 100M
MaxRecursion 10
MaxFiles 15000
{excl}
"""
            with open('/etc/clamav/clamd.conf', 'w') as f:
                f.write(conf)
            os.chmod('/etc/clamav/clamd.conf', 0o644)
        except Exception as e:
            logger.error(f"av _configurar_daemon: {e}")

    # ════════════════════════════════════════════════════
    # ATUALIZAR BANCO
    # ════════════════════════════════════════════════════

    def atualizar_banco(self) -> dict:
        try:
            r_ativo = executar_comando(
                ['systemctl', 'is-active', 'clamav-freshclam'], timeout=5
            )
            freshclam_estava_ativo = 'active' == r_ativo['saida'].strip()
            if freshclam_estava_ativo:
                executar_comando(
                    ['systemctl', 'stop', 'clamav-freshclam'], timeout=30
                )
                time.sleep(2)

            self._criar_diretorios()
            self._corrigir_permissoes()

            r = executar_comando(['freshclam', '--no-warnings'], timeout=900)

            if freshclam_estava_ativo:
                executar_comando(
                    ['systemctl', 'start', 'clamav-freshclam'], timeout=30
                )

            saida = (r.get('saida', '') + r.get('erro', '')).lower()
            if r['sucesso'] or 'up to date' in saida or 'up-to-date' in saida:
                self._config['ultimo_update_db'] = \
                    datetime.now().strftime('%d/%m/%Y %H:%M')
                self._salvar_config()
                return {'sucesso': True,
                        'mensagem': 'Banco de vírus atualizado!'}
            return {
                'sucesso': False,
                'erro': 'Falha ao atualizar o banco de vírus: '
                        + (r.get('erro') or r.get('saida') or 'sem detalhes')[-200:]
            }
        except Exception as e:
            logger.error(f"av atualizar_banco: {e}")
            return {'sucesso': False, 'erro': str(e)}


    # ════════════════════════════════════════════════════
    # SCAN
    # ════════════════════════════════════════════════════

    # ── helpers ──────────────────────────────────────────

    _PREFIXOS_SISTEMA = (
        '/usr/', '/bin/', '/sbin/', '/lib/', '/lib32/', '/lib64/',
        '/etc/', '/boot/', '/opt/', '/var/lib/dpkg/',
    )

    def _daemon_ativo(self) -> bool:
        r = executar_comando(
            ['systemctl', 'is-active', 'clamav-daemon'], timeout=5
        )
        return r['saida'].strip() == 'active' and \
            os.path.exists('/run/clamav/clamd.ctl')

    def _horas_desde(self, chave_iso: str) -> float:
        v = self._config.get(chave_iso)
        if not v:
            return 9999.0
        try:
            return (datetime.now() -
                    datetime.fromisoformat(v)).total_seconds() / 3600
        except Exception:
            return 9999.0

    @staticmethod
    def _carga_1min() -> float:
        try:
            with open('/proc/loadavg') as f:
                return float(f.read().split()[0])
        except Exception:
            return 0.0

    def _caminhos_scan(self, tipo: str, caminho: str) -> list:
        homes = [u['home'] for u in obter_usuarios_sistema()]
        if tipo == 'completo':
            cams = ['/']
        elif tipo == 'rapido':
            cams = ['/tmp', '/var/tmp', '/root'] + homes
        elif tipo == 'diario':
            cams = self._config.get(
                'scan_diario_dirs', ['/home', '/tmp']
            )
        else:
            # personalizado: valida (sem shell, mas valida mesmo assim)
            real = os.path.realpath(str(caminho or ''))
            if not real.startswith('/') or '\n' in real or \
                    not os.path.exists(real):
                return []
            cams = [real]
        return [c for c in cams if os.path.exists(c)]

    def _montar_cmd_scan(self, caminhos: list, usar_daemon: bool,
                         file_list: str = None) -> list:
        if usar_daemon:
            cmd = ['clamdscan', '--fdpass', '-v']
        else:
            cmd = []
            if shutil.which('nice'):
                cmd += ['nice', '-n', '19']
            if shutil.which('ionice'):
                cmd += ['ionice', '-c3']
            cmd += ['clamscan', '-r', '-v',
                    '--max-filesize=100M', '--max-scansize=200M']
            for x in self._EXCLUIR:
                cmd.append(f'--exclude-dir={x}')
            cmd.append(f'--exclude-dir=^{self._q_path}($|/)')
        if file_list:
            cmd.append(f'--file-list={file_list}')
        else:
            cmd += caminhos
        return cmd

    def _executar_scan_cmd(self, cmd: list) -> dict:
        """
        Executa o scan UMA vez e lê a saída em streaming.
        Só arquivos com 'FOUND' vão para a quarentena.
        Código 2 (erro do clamscan) NUNCA move arquivo.
        """
        verificados, ameacas, suspeitos = 0, 0, []
        self._proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors='replace', bufsize=1
        )
        try:
            for linha in self._proc.stdout:
                if not self._scan_ativo:
                    self._proc.terminate()
                    break
                linha = linha.rstrip('\n')
                if linha.endswith(' FOUND'):
                    arq, _, virus = linha[:-6].rpartition(': ')
                    if not arq:
                        continue
                    ameacas += 1
                    self._scan_info['ameacas_encontradas'] = ameacas
                    if arq.startswith(self._PREFIXOS_SISTEMA):
                        # Nunca mover arquivo do sistema sozinho
                        suspeitos.append({'arquivo': arq, 'virus': virus})
                        logger.warning(
                            f"AMEAÇA em arquivo de SISTEMA (não movido): "
                            f"{arq} -> {virus}")
                    else:
                        self._mover_quarentena(arq, virus)
                        self._ameacas_novas += 1
                        logger.warning(f"Vírus: {arq} -> {virus}")
                elif linha.endswith(': OK'):
                    verificados += 1
                    if verificados % 50 == 0:
                        self._scan_info['arquivos_verificados'] = verificados
                        self._scan_info['progresso'] = \
                            f'{verificados} arquivos verificados'
            self._proc.wait(timeout=30)
        except Exception as e:
            logger.error(f"av scan stream: {e}")
        codigo = self._proc.returncode
        self._scan_info['arquivos_verificados'] = verificados
        if suspeitos:
            self._scan_info['suspeitos_sistema'] = suspeitos
            self._ameacas_novas += len(suspeitos)
        return {'verificados': verificados, 'ameacas': ameacas,
                'codigo': codigo}

    # ── API de scan ───────────────────────────────────────

    def iniciar_scan(
        self,
        caminho: str = '/home',
        tipo: str = 'diario'
    ) -> dict:
        """tipo: 'diario' | 'completo' | 'rapido' | 'personalizado'"""
        if not self._lock.acquire(blocking=False):
            return {'sucesso': False, 'erro': 'Scan já em andamento'}
        if self._scan_ativo:
            self._lock.release()
            return {'sucesso': False, 'erro': 'Scan já em andamento'}

        caminhos = self._caminhos_scan(tipo, caminho)
        if not caminhos:
            self._lock.release()
            return {'sucesso': False, 'erro': 'Caminho inválido'}
        if not self._clamav_instalado():
            self._lock.release()
            return {'sucesso': False, 'erro': 'ClamAV não instalado'}

        self._scan_ativo = True       # antes da thread

        def _rodar():
            self._scan_info = {
                'tipo':                 tipo,
                'caminho':              ' '.join(caminhos),
                'inicio':               datetime.now().isoformat(),
                'progresso':            'iniciando...',
                'arquivos_verificados': 0,
                'ameacas_encontradas':  0,
            }
            try:
                # Scan completo: sempre clamscan (clamdscan percorre as
                # pastas no cliente e não aplicaria as exclusões)
                usar_daemon = self._daemon_ativo() and tipo != 'completo'
                cmd = self._montar_cmd_scan(caminhos, usar_daemon)
                self._scan_info['motor'] = \
                    'clamd' if usar_daemon else 'clamscan'
                self._scan_info['progresso'] = 'escaneando...'
                res = self._executar_scan_cmd(cmd)
                if res['codigo'] == 2:
                    self._scan_info['progresso'] = \
                        'concluído com avisos (alguns arquivos ilegíveis)'
                else:
                    self._scan_info['progresso'] = 'concluído'
                self._scan_info['fim'] = datetime.now().isoformat()
                chave = ('ultimo_scan_completo' if tipo == 'completo'
                         else 'ultimo_scan_diario')
                agora = datetime.now()
                self._config[chave] = agora.strftime('%d/%m/%Y %H:%M')
                self._config[chave + '_iso'] = agora.isoformat()
                self._salvar_config()
            except Exception as e:
                logger.error(f"av scan: {e}")
                self._scan_info['progresso'] = f'erro: {e}'
            finally:
                self._scan_ativo = False
                self._lock.release()

        threading.Thread(target=_rodar, daemon=True).start()
        return {
            'sucesso': True,
            'mensagem': f"Scan {tipo} iniciado em: {' '.join(caminhos)}"
        }

    def status_scan(self) -> dict:
        return {'ativo': self._scan_ativo, **self._scan_info}

    def parar_scan(self) -> dict:
        self._scan_ativo = False
        try:
            if self._proc and self._proc.poll() is None:
                self._proc.terminate()
        except Exception:
            pass
        return {'sucesso': True, 'mensagem': 'Scan interrompido'}

    # ── Arquivos novos + scans agendados ──────────────────

    def _scan_recentes(self, minutos: int = 40) -> int:
        """
        Escaneia só arquivos criados/alterados nos últimos N minutos
        (Downloads, Desktop, /tmp...). Rápido e leve: é a proteção
        contínua do RRFS. Retorna nº de ameaças.
        """
        homes = [u['home'] for u in obter_usuarios_sistema()]
        dirs = [d for d in ['/tmp', '/var/tmp', '/root'] + homes
                if os.path.isdir(d)]
        if not dirs:
            return 0
        podar = [
            '*/.cache/*', '*/.mozilla/*', '*/.var/app/*',
            '*/.config/google-chrome/*', '*/.config/chromium/*',
            '*/.local/share/containers/*', '*/.local/share/Trash/*',
            '*/.local/share/flatpak/*', f'{self._q_path}/*',
        ]
        cmd = ['find'] + dirs + ['-xdev', '(']
        for i, pad in enumerate(podar):
            if i:
                cmd.append('-o')
            cmd += ['-path', pad]
        cmd += [')', '-prune', '-o', '-type', 'f',
                '-mmin', f'-{int(minutos)}', '-size', '-100M', '-print']
        r = executar_comando(cmd, timeout=120)
        arquivos = [a for a in r['saida'].splitlines() if a.strip()][:500]
        if not arquivos:
            return 0

        lista = os.path.join(self.base_dir, 'dados', 'scan_recentes.txt')
        with open(lista, 'w') as f:
            f.write('\n'.join(arquivos) + '\n')
        try:
            self._scan_ativo = True
            self._scan_info = {
                'tipo': 'recentes', 'inicio': datetime.now().isoformat(),
                'progresso': 'arquivos novos...',
                'arquivos_verificados': 0, 'ameacas_encontradas': 0,
            }
            cmd = self._montar_cmd_scan(
                [], self._daemon_ativo(), file_list=lista
            )
            res = self._executar_scan_cmd(cmd)
            self._scan_info['progresso'] = 'concluído'
            return res['ameacas']
        finally:
            self._scan_ativo = False
            try:
                os.remove(lista)
            except Exception:
                pass

    def verificar_scan_agendado(self) -> dict:
        """
        Chamado pelo sistema autônomo (a cada 30 min).
        Substitui os crons antigos: respeita bateria e carga.
        """
        acoes = []
        try:
            if not self._clamav_instalado():
                return {'acoes': acoes, 'ameacas': 0}

            novas = 0
            if not self._lock.locked() and \
                    self._config.get('protecao_tempo_real') and \
                    self._lock.acquire(blocking=False):
                try:
                    n = self._scan_recentes(40)
                    if n:
                        acoes.append(
                            f'🦠 {n} ameaça(s) em arquivos novos')
                finally:
                    self._lock.release()

            if not em_bateria() and self._carga_1min() < 2.0 \
                    and not self._lock.locked():
                if self._horas_desde('ultimo_scan_diario_iso') >= 24:
                    if self.iniciar_scan(tipo='diario').get('sucesso'):
                        acoes.append('🔍 Scan diário iniciado')
                elif self._config.get('scan_semanal', True) and \
                        self._horas_desde('ultimo_scan_completo_iso') >= 168:
                    if self.iniciar_scan(tipo='completo').get('sucesso'):
                        acoes.append('🔍 Scan completo semanal iniciado')

            novas, self._ameacas_novas = self._ameacas_novas, 0
            return {'acoes': acoes, 'ameacas': novas}
        except Exception as e:
            logger.error(f"av verificar_scan_agendado: {e}")
            return {'acoes': acoes, 'ameacas': 0}


    # ════════════════════════════════════════════════════
    # QUARENTENA
    # ════════════════════════════════════════════════════

    def _mover_quarentena(
        self, arquivo_orig: str, virus_nome: str
    ):
        try:
            st  = os.stat(arquivo_orig)
            ts  = datetime.now().strftime('%Y%m%d_%H%M%S')
            rid = hashlib.md5(
                f"{arquivo_orig}{ts}".encode()
            ).hexdigest()[:8]
            nome_q = f"{rid}_{os.path.basename(arquivo_orig)}"
            dest = os.path.join(self._q_path, nome_q)
            shutil.move(arquivo_orig, dest)
            os.chmod(dest, 0o600)   # sem execução

            meta = self._carregar_quarentena_meta()
            meta.append({
                'id':           rid,
                'arquivo_orig': arquivo_orig,
                'arquivo_q':    dest,
                'virus':        virus_nome,
                'data':         datetime.now().isoformat(),
                'tamanho':      os.path.getsize(dest),
                'mode':         st.st_mode & 0o7777,
                'uid':          st.st_uid,
                'gid':          st.st_gid,
            })
            self._salvar_quarentena_meta(meta)
        except Exception as e:
            logger.error(f"av _mover_quarentena: {e}")

    def listar_quarentena(self) -> list:
        return self._carregar_quarentena_meta()

    def restaurar_quarentena(self, rid: str) -> dict:
        try:
            meta = self._carregar_quarentena_meta()
            for i, item in enumerate(meta):
                if item.get('id') == rid:
                    orig  = item['arquivo_orig']
                    arq_q = item['arquivo_q']
                    if not os.path.exists(arq_q):
                        return {'sucesso': False,
                                'erro': 'Arquivo não encontrado'}
                    if os.path.exists(orig):
                        return {'sucesso': False,
                                'erro': 'Já existe um arquivo no local original'}
                    os.makedirs(os.path.dirname(orig), exist_ok=True)
                    shutil.move(arq_q, orig)
                    try:
                        os.chown(orig, item.get('uid', 0), item.get('gid', 0))
                        os.chmod(orig, item.get('mode', 0o600))
                    except Exception:
                        pass
                    meta.pop(i)
                    self._salvar_quarentena_meta(meta)
                    return {'sucesso': True,
                            'mensagem': f'Restaurado: {orig}'}
            return {'sucesso': False, 'erro': 'Item não encontrado'}
        except Exception as e:
            logger.error(f"av restaurar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def remover_quarentena(self, rid: str) -> dict:
        try:
            meta = self._carregar_quarentena_meta()
            for i, item in enumerate(meta):
                if item.get('id') == rid:
                    arq_q = item['arquivo_q']
                    if os.path.exists(arq_q):
                        os.remove(arq_q)
                    meta.pop(i)
                    self._salvar_quarentena_meta(meta)
                    return {
                        'sucesso': True,
                        'mensagem': 'Removido permanentemente'
                    }
            return {
                'sucesso': False,
                'erro': 'Item não encontrado'
            }
        except Exception as e:
            logger.error(
                f"av remover_quarentena: {e}"
            )
            return {'sucesso': False, 'erro': str(e)}

    def _carregar_quarentena_meta(self) -> list:
        path = os.path.join(
            self.base_dir, 'dados', 'quarentena_meta.json'
        )
        try:
            if os.path.exists(path):
                with open(path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"av carregar_q_meta: {e}")
        return []

    def _salvar_quarentena_meta(self, meta: list):
        path = os.path.join(
            self.base_dir, 'dados', 'quarentena_meta.json'
        )
        salvar_json(path, meta)

    # ── Hashes ────────────────────────────────────────────

    def _carregar_hashes(self) -> dict:
        try:
            if os.path.exists(self._hashes_path):
                with open(self._hashes_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"av carregar_hashes: {e}")
        return {}

    def _salvar_hashes(self, hashes: dict):
        salvar_json(self._hashes_path, hashes)

    # ── Proteção Tempo Real ───────────────────────────────

    def configurar_protecao_tempo_real(
        self, ativo: bool
    ) -> dict:
        try:
            if ativo:
                executar_comando(
                    'systemctl enable clamav-daemon',
                    timeout=10
                )
                r = executar_comando(
                    'systemctl start clamav-daemon',
                    timeout=30
                )
                if not r['sucesso']:
                    return {
                        'sucesso': False,
                        'erro': 'Falha ao iniciar daemon'
                    }
            else:
                executar_comando(
                    'systemctl stop clamav-daemon',
                    timeout=10
                )
                executar_comando(
                    'systemctl disable clamav-daemon',
                    timeout=10
                )

            self._config['protecao_tempo_real'] = ativo
            self._salvar_config()
            estado = 'ativada' if ativo else 'desativada'
            return {
                'sucesso': True,
                'mensagem': (
                    f'Proteção tempo real {estado}.'
                )
            }
        except Exception as e:
            logger.error(
                f"av protecao_tempo_real: {e}"
            )
            return {'sucesso': False, 'erro': str(e)}

    # ── Cron ──────────────────────────────────────────────

    def _configurar_cron(self):
        """
        Os crons antigos (scan --move de / inteiro, sem exclusões e sem
        checar bateria) foram substituídos pelo agendamento interno
        (verificar_scan_agendado). Aqui só apagamos o cron legado.
        """
        try:
            if os.path.exists('/etc/cron.d/rrfs-clamav'):
                os.remove('/etc/cron.d/rrfs-clamav')
                logger.info("Cron legado do ClamAV removido")
        except Exception as e:
            logger.error(f"av _configurar_cron: {e}")
