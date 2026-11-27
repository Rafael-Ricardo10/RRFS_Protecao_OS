#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Atualizações - RRFS Proteção OS
Debian apt + Flatpak por usuário
"""

import os
import json
import logging
import threading
from datetime import datetime

from modulos.utils import (
    executar_comando,
    obter_usuarios_sistema,
)

logger = logging.getLogger('RRFS.Atualizacoes')


class AtualizacoesManager:

    def __init__(self, base_dir: str):
        self.base_dir  = base_dir
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'atualizacoes_config.json'
        )
        self._config        = self._carregar()
        self._atualizando   = False
        self._update_info: dict = {}
        self._lock          = threading.Lock()

    # ── Config ────────────────────────────────────────────

    def _carregar(self) -> dict:
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"upd carregar: {e}")
        return {
            'auto_debian':  True,
            'auto_flatpak': True,
            'intervalo_h':  24,
            'ultimo_debian':  '--',
            'ultimo_flatpak': '--',
            'historico':    [],
        }

    def _salvar(self):
        try:
            os.makedirs(
                os.path.dirname(self._cfg_path),
                exist_ok=True
            )
            with open(self._cfg_path, 'w') as f:
                json.dump(
                    self._config, f,
                    indent=2, ensure_ascii=False
                )
        except Exception as e:
            logger.error(f"upd salvar: {e}")

    def _registrar_historico(
        self, tipo: str, resultado: str
    ):
        try:
            hist = self._config.get('historico', [])
            hist.insert(0, {
                'tipo':      tipo,
                'resultado': resultado,
                'data':      datetime.now().isoformat(),
            })
            # Manter apenas últimos 50
            self._config['historico'] = hist[:50]
            self._salvar()
        except Exception as e:
            logger.error(f"upd historico: {e}")

    # ════════════════════════════════════════════════════
    # STATUS
    # ════════════════════════════════════════════════════

    def obter_status(self) -> dict:
        try:
            pendentes_debian  = self._verificar_pendentes()
            pendentes_flatpak = \
                self._verificar_flatpak_pendentes()
            usuarios = obter_usuarios_sistema()

            return {
                'atualizando':      self._atualizando,
                'update_info':      self._update_info,
                'pendentes_debian': pendentes_debian,
                'pendentes_flatpak': pendentes_flatpak,
                'auto_debian':      self._config.get(
                    'auto_debian', True
                ),
                'auto_flatpak':     self._config.get(
                    'auto_flatpak', True
                ),
                'intervalo_h':      self._config.get(
                    'intervalo_h', 24
                ),
                'ultimo_debian':    self._config.get(
                    'ultimo_debian', '--'
                ),
                'ultimo_flatpak':   self._config.get(
                    'ultimo_flatpak', '--'
                ),
                'historico':        self._config.get(
                    'historico', []
                )[:10],
                'usuarios':         [
                    u['nome'] for u in usuarios
                ],
                'timestamp':        datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"upd obter_status: {e}")
            return {
                'atualizando': False,
                'erro': str(e)
            }

    def _verificar_pendentes(self) -> list:
        """Lista pacotes Debian com atualização."""
        try:
            r = executar_comando(
                'apt-get -s upgrade 2>/dev/null '
                '| grep "^Inst" | head -30',
                timeout=30
            )
            if not r['sucesso']:
                return []
            pacotes = []
            for linha in r['saida'].splitlines():
                if linha.startswith('Inst'):
                    partes = linha.split()
                    if len(partes) >= 2:
                        pacotes.append({
                            'nome':  partes[1],
                            'linha': linha,
                        })
            return pacotes
        except Exception as e:
            logger.error(f"upd _verificar_pendentes: {e}")
            return []

    def _verificar_flatpak_pendentes(self) -> list:
        """Verifica atualizações Flatpak disponíveis."""
        try:
            r = executar_comando(
                'flatpak remote-ls --updates 2>/dev/null '
                '| head -20',
                timeout=30
            )
            if not r['sucesso'] or not r['saida']:
                return []
            atualizacoes = []
            for linha in r['saida'].splitlines():
                if linha.strip():
                    partes = linha.split()
                    atualizacoes.append({
                        'nome':  partes[0] if partes else linha,
                        'linha': linha,
                    })
            return atualizacoes
        except Exception as e:
            logger.error(
                f"upd _verificar_flatpak_pendentes: {e}"
            )
            return []

    # ════════════════════════════════════════════════════
    # ATUALIZAR DEBIAN
    # ════════════════════════════════════════════════════

    def atualizar_debian(
        self, callback_destravar=None
    ) -> dict:
        """
        Atualiza sistema Debian.
        Se sistema estiver travado (chattr), chama
        callback para destravar/retravar.
        """
        if self._atualizando:
            return {
                'sucesso': False,
                'erro': 'Atualização já em andamento'
            }

        def _rodar():
            self._atualizando = True
            self._update_info = {
                'tipo':      'debian',
                'inicio':    datetime.now().isoformat(),
                'progresso': 'iniciando...',
            }
            try:
                # 1. Destravar se necessário
                if callback_destravar:
                    self._update_info['progresso'] = \
                        'destravando sistema...'
                    callback_destravar(travar=False)

                # 2. apt update
                self._update_info['progresso'] = \
                    'apt update...'
                r1 = executar_comando(
                    'apt-get update -qq 2>&1',
                    timeout=120
                )

                # 3. apt upgrade
                self._update_info['progresso'] = \
                    'apt upgrade...'
                r2 = executar_comando(
                    'DEBIAN_FRONTEND=noninteractive '
                    'apt-get upgrade -y '
                    '-o Dpkg::Options::="'
                    '--force-confdef" '
                    '-o Dpkg::Options::="'
                    '--force-confold" '
                    '2>&1',
                    timeout=600
                )

                # 4. apt autoremove
                self._update_info['progresso'] = \
                    'limpando pacotes...'
                executar_comando(
                    'apt-get autoremove -y 2>&1',
                    timeout=120
                )
                executar_comando(
                    'apt-get autoclean 2>&1',
                    timeout=30
                )

                sucesso = r1['sucesso'] or r2['sucesso']
                resultado = 'sucesso' if sucesso else 'falha'

                self._config['ultimo_debian'] = \
                    datetime.now().strftime(
                        '%d/%m/%Y %H:%M'
                    )
                self._registrar_historico(
                    'debian', resultado
                )
                self._update_info['progresso'] = \
                    'concluído'
                self._update_info['fim'] = \
                    datetime.now().isoformat()
                self._update_info['resultado'] = resultado

            except Exception as e:
                logger.error(f"upd debian: {e}")
                self._update_info['progresso'] = \
                    f'erro: {e}'
                self._update_info['resultado'] = 'erro'
            finally:
                # 5. Retravar
                if callback_destravar:
                    self._update_info['progresso'] = \
                        'retravanado sistema...'
                    callback_destravar(travar=True)
                self._atualizando = False

        threading.Thread(
            target=_rodar, daemon=True
        ).start()
        return {
            'sucesso': True,
            'mensagem': 'Atualização Debian iniciada!'
        }

    # ════════════════════════════════════════════════════
    # ATUALIZAR FLATPAK
    # ════════════════════════════════════════════════════

    def atualizar_flatpak(self) -> dict:
        """
        Atualiza Flatpak para todos os usuários do sistema.
        Executa: flatpak update -y no perfil de cada usuário.
        """
        if self._atualizando:
            return {
                'sucesso': False,
                'erro': 'Atualização já em andamento'
            }

        def _rodar():
            self._atualizando = True
            self._update_info = {
                'tipo':      'flatpak',
                'inicio':    datetime.now().isoformat(),
                'progresso': 'verificando usuários...',
                'resultados_usuarios': [],
            }
            try:
                usuarios = obter_usuarios_sistema()
                resultados = []

                # Atualizar Flatpak sistema (root)
                self._update_info['progresso'] = \
                    'atualizando flatpak sistema...'
                r_sys = executar_comando(
                    'flatpak update -y 2>&1',
                    timeout=300
                )
                resultados.append({
                    'usuario': 'sistema',
                    'sucesso': r_sys['sucesso'],
                    'saida':   r_sys['saida'][:200],
                })

                # Atualizar Flatpak de cada usuário
                for usr in usuarios:
                    nome = usr['nome']
                    uid  = usr['uid']

                    self._update_info['progresso'] = \
                        f'atualizando flatpak: {nome}...'

                    # Executar como o usuário específico
                    # para atualizar apps do perfil dele
                    cmd = (
                        f'sudo -u {nome} '
                        f'flatpak update -y '
                        f'--user 2>&1'
                    )
                    r_usr = executar_comando(
                        cmd, timeout=180
                    )
                    resultados.append({
                        'usuario': nome,
                        'sucesso': r_usr['sucesso'],
                        'saida':   r_usr['saida'][:200],
                    })
                    logger.info(
                        f"Flatpak {nome}: "
                        f"{'ok' if r_usr['sucesso'] else 'falha'}"
                    )

                self._update_info[
                    'resultados_usuarios'
                ] = resultados

                self._config['ultimo_flatpak'] = \
                    datetime.now().strftime(
                        '%d/%m/%Y %H:%M'
                    )
                self._registrar_historico(
                    'flatpak', 'sucesso'
                )
                self._update_info['progresso'] = \
                    'concluído'
                self._update_info['fim'] = \
                    datetime.now().isoformat()

            except Exception as e:
                logger.error(f"upd flatpak: {e}")
                self._update_info['progresso'] = \
                    f'erro: {e}'
            finally:
                self._atualizando = False

        threading.Thread(
            target=_rodar, daemon=True
        ).start()
        return {
            'sucesso': True,
            'mensagem': (
                'Atualização Flatpak iniciada '
                'para todos os usuários!'
            )
        }

    def status_atualizacao(self) -> dict:
        return {
            'ativo': self._atualizando,
            **self._update_info
        }

    # ── Configurações auto ────────────────────────────────

    def configurar_auto(
        self, auto_debian: bool, auto_flatpak: bool,
        intervalo_h: int = 24
    ) -> dict:
        try:
            self._config['auto_debian']  = auto_debian
            self._config['auto_flatpak'] = auto_flatpak
            self._config['intervalo_h']  = max(1, intervalo_h)
            self._salvar()
            self._configurar_cron()
            return {
                'sucesso': True,
                'mensagem': 'Configurações salvas!'
            }
        except Exception as e:
            logger.error(f"upd configurar_auto: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def _configurar_cron(self):
        try:
            linhas = ['# RRFS Proteção OS - Atualizações\n']

            if self._config.get('auto_debian', True):
                linhas.append(
                    '# Atualização Debian diária 3h\n'
                    '0 3 * * * root '
                    'DEBIAN_FRONTEND=noninteractive '
                    'apt-get update -qq && '
                    'apt-get upgrade -y -q '
                    '>> /var/log/rrfs/apt_auto.log 2>&1\n'
                )

            if self._config.get('auto_flatpak', True):
                linhas.append(
                    '# Atualização Flatpak diária 4h\n'
                    '0 4 * * * root '
                    'flatpak update -y '
                    '>> /var/log/rrfs/flatpak_auto.log 2>&1\n'
                )
                # Por usuário
                try:
                    for usr in obter_usuarios_sistema():
                        nome = usr['nome']
                        linhas.append(
                            f'30 4 * * * {nome} '
                            f'flatpak update -y --user '
                            f'>> /var/log/rrfs/'
                            f'flatpak_{nome}.log 2>&1\n'
                        )
                except Exception:
                    pass

            with open(
                '/etc/cron.d/rrfs-atualizacoes', 'w'
            ) as f:
                f.writelines(linhas)
            os.chmod(
                '/etc/cron.d/rrfs-atualizacoes', 0o644
            )
        except Exception as e:
            logger.error(f"upd _configurar_cron: {e}")
