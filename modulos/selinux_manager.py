#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AppArmor/SELinux Manager - RRFS Proteção OS
Adaptado para Desktop/Notebook Debian
"""

import os
import re
import glob
import json
import logging
from datetime import datetime

from modulos.utils import executar_comando, escrever_arquivo

logger = logging.getLogger('RRFS.SELinux')


class SELinuxManager:

    def __init__(self, base_dir: str):
        self.base_dir  = base_dir
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'selinux_config.json'
        )
        self._config = self._carregar()

    # ── Persistência ─────────────────────────────────────

    def _carregar(self) -> dict:
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"selinux carregar: {e}")
        return {
            'motor':  'apparmor',
            'ativo':  False,
            'perfis_personalizados': []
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
            logger.error(f"selinux salvar: {e}")

    # ── Detecção ──────────────────────────────────────────

    def _detectar_motor(self) -> str:
        """Detecta AppArmor ou SELinux disponível."""
        # AppArmor (padrão Debian desktop)
        for cmd in [
            'apparmor_status',
            'aa-status',
        ]:
            r = executar_comando(
                f'which {cmd} 2>/dev/null', timeout=5
            )
            if r['sucesso']:
                return 'apparmor'

        r = executar_comando(
            'dpkg -l apparmor 2>/dev/null | grep "^ii"',
            timeout=5
        )
        if r['sucesso']:
            return 'apparmor'

        # SELinux (menos comum no Debian)
        r = executar_comando(
            'which sestatus 2>/dev/null', timeout=5
        )
        if r['sucesso']:
            return 'selinux'

        return 'nenhum'

    # ════════════════════════════════════════════════════
    # STATUS
    # ════════════════════════════════════════════════════

    def obter_status(self) -> dict:
        try:
            motor = self._detectar_motor()
            if motor == 'apparmor':
                return self._status_apparmor()
            elif motor == 'selinux':
                return self._status_selinux()
            return {
                'motor':     'nenhum',
                'instalado': False,
                'ativo':     False,
                'modo':      '--',
                'mensagem':  'AppArmor não instalado.',
                'perfis':    [],
                'timestamp': datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"selinux obter_status: {e}")
            return {
                'motor': 'erro',
                'ativo': False,
                'erro':  str(e)
            }

    def _status_apparmor(self) -> dict:
        try:
            # Serviço ativo?
            r = executar_comando(
                'systemctl is-active apparmor 2>/dev/null',
                timeout=10
            )
            ativo = (
                r['sucesso'] and
                'active' in r.get('saida', '')
            )

            # Kernel habilitado?
            r2 = executar_comando(
                'cat /sys/module/apparmor/parameters/enabled '
                '2>/dev/null',
                timeout=5
            )
            kernel_aa = (
                r2['sucesso'] and
                'Y' in r2.get('saida', '')
            )

            # Status detalhado
            r3 = executar_comando(
                'apparmor_status 2>/dev/null || '
                'aa-status 2>/dev/null',
                timeout=15
            )
            texto = r3.get('saida', '')

            perfis_enforce  = 0
            perfis_complain = 0
            processos       = 0

            m = re.search(
                r'(\d+) profiles? are in enforce mode', texto
            )
            if m:
                perfis_enforce = int(m.group(1))

            m = re.search(
                r'(\d+) profiles? are in complain mode', texto
            )
            if m:
                perfis_complain = int(m.group(1))

            m = re.search(
                r'(\d+) processes? have profiles?', texto
            )
            if m:
                processos = int(m.group(1))

            # GRUB configurado?
            grub_ok = False
            try:
                with open('/etc/default/grub', 'r') as f:
                    grub_ok = 'apparmor=1' in f.read()
            except Exception:
                pass

            return {
                'motor':             'apparmor',
                'instalado':         True,
                'ativo':             ativo or kernel_aa,
                'modo': 'enforce' if (ativo or kernel_aa)
                        else 'disabled',
                'perfis_enforce':    perfis_enforce,
                'perfis_complain':   perfis_complain,
                'processos':         processos,
                'kernel_ativo':      kernel_aa,
                'grub_configurado':  grub_ok,
                'precisa_reiniciar': not kernel_aa,
                'texto_completo':    texto[:600],
                'perfis':            self._listar_perfis_aa(),
                'timestamp':         datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"_status_apparmor: {e}")
            return {
                'motor': 'apparmor',
                'ativo': False,
                'erro':  str(e)
            }

    def _status_selinux(self) -> dict:
        try:
            r    = executar_comando(
                'sestatus 2>/dev/null', timeout=10
            )
            texto = r.get('saida', '')
            ativo = 'enabled' in texto.lower()
            modo  = 'enforcing'

            m = re.search(r'Current mode:\s*(\w+)', texto)
            if m:
                modo = m.group(1)

            return {
                'motor':          'selinux',
                'instalado':      True,
                'ativo':          ativo,
                'modo':           modo,
                'texto_completo': texto,
                'perfis':         [],
                'timestamp':      datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"_status_selinux: {e}")
            return {'motor': 'selinux', 'ativo': False}

    def _listar_perfis_aa(self) -> list:
        try:
            # Tentar JSON primeiro
            r = executar_comando(
                'aa-status --json 2>/dev/null', timeout=10
            )
            if r['sucesso'] and r['saida']:
                try:
                    dados  = json.loads(r['saida'])
                    perfis = []
                    for nome, modo in \
                            dados.get('profiles', {}).items():
                        perfis.append({
                            'nome': nome,
                            'modo': modo
                        })
                    return perfis[:60]
                except Exception:
                    pass

            # Fallback: listar diretório
            r2 = executar_comando(
                'ls /etc/apparmor.d/ 2>/dev/null',
                timeout=5
            )
            perfis = []
            if r2['sucesso']:
                for p in r2['saida'].splitlines():
                    p = p.strip()
                    if p and not p.startswith('#') \
                            and '.' in p:
                        perfis.append({
                            'nome': p,
                            'modo': 'enforce'
                        })
            return perfis
        except Exception as e:
            logger.error(f"_listar_perfis_aa: {e}")
            return []

    # ════════════════════════════════════════════════════
    # ATIVAR
    # ════════════════════════════════════════════════════

    def ativar(self) -> dict:
        try:
            motor = self._detectar_motor()

            if motor == 'nenhum':
                r = executar_comando(
                    'apt-get install -y '
                    'apparmor apparmor-utils '
                    'apparmor-profiles '
                    'apparmor-profiles-extra',
                    timeout=300
                )
                if not r['sucesso']:
                    return {
                        'sucesso': False,
                        'erro': 'Falha ao instalar AppArmor'
                    }
                motor = 'apparmor'

            if motor == 'apparmor':
                # Configurar GRUB
                self._configurar_grub_apparmor()

                # Habilitar serviço
                executar_comando(
                    'systemctl enable apparmor',
                    timeout=10
                )
                executar_comando(
                    'systemctl start apparmor',
                    timeout=30
                )

                # Instalar perfis desktop
                self._instalar_perfis_desktop()

                # Enforce seletivo seguro
                self._aplicar_enforce_seguro()

                self._config['ativo'] = True
                self._config['motor'] = 'apparmor'
                self._salvar()

                return {
                    'sucesso': True,
                    'mensagem': (
                        'AppArmor ativado com perfis desktop! '
                        'Reinicie para efeito completo no kernel.'
                    )
                }

            elif motor == 'selinux':
                r = executar_comando(
                    'setenforce 1 2>/dev/null', timeout=10
                )
                self._config['ativo'] = True
                self._salvar()
                return {
                    'sucesso': True,
                    'mensagem': 'SELinux ativado (enforce).'
                }

        except Exception as e:
            logger.error(f"selinux ativar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ── Perfis Desktop ────────────────────────────────────

    def _instalar_perfis_desktop(self):
        """
        Não instala mais perfis próprios. O 'rrfs-libvirt' declarava
        /usr/sbin/libvirtd, o MESMO nome do perfil oficial do Debian, e
        podia substituí-lo ou gerar conflito ao carregar o AppArmor.
        Aqui só removemos esses perfis de versões anteriores.
        """
        for nome in ('rrfs-libvirt', 'rrfs-browsers'):
            path = f'/etc/apparmor.d/{nome}'
            if os.path.exists(path):
                executar_comando(['apparmor_parser', '-R', path], timeout=15)
                try:
                    os.remove(path)
                    logger.info(f"Perfil legado removido: {path}")
                except Exception as e:
                    logger.error(f"remover {path}: {e}")
        if os.path.exists('/etc/apparmor.d/usr.sbin.libvirtd'):
            executar_comando(
                ['apparmor_parser', '-r', '/etc/apparmor.d/usr.sbin.libvirtd'],
                timeout=20)

    def _aplicar_enforce_seguro(self):
        """
        Enforce seletivo para desktop:
        - NÃO bloqueia apps do usuário
        - Foca em serviços de sistema
        """
        try:
            # Enforce apenas em serviços seguros
            perfis_enforce = [
                '/etc/apparmor.d/usr.sbin.mysqld',
                '/etc/apparmor.d/usr.sbin.apache2',
                '/etc/apparmor.d/usr.sbin.nginx',
                '/etc/apparmor.d/usr.sbin.sshd',
                '/etc/apparmor.d/usr.sbin.rsyslogd',
            ]

            # Complain para o resto (monitora sem bloquear)
            perfis_complain = [
                '/etc/apparmor.d/rrfs-browsers',
                '/etc/apparmor.d/rrfs-flatpak',
            ]

            for perfil in perfis_enforce:
                if os.path.exists(perfil):
                    executar_comando(
                        f'aa-enforce "{perfil}" 2>/dev/null',
                        timeout=10
                    )

            for perfil in perfis_complain:
                if os.path.exists(perfil):
                    executar_comando(
                        f'aa-complain "{perfil}" 2>/dev/null',
                        timeout=10
                    )

        except Exception as e:
            logger.error(
                f"_aplicar_enforce_seguro: {e}"
            )

    # ════════════════════════════════════════════════════
    # DESATIVAR
    # ════════════════════════════════════════════════════

    def desativar(self) -> dict:
        try:
            motor = self._detectar_motor()

            if motor == 'apparmor':
                executar_comando(
                    'systemctl stop apparmor',
                    timeout=15
                )
                executar_comando(
                    'aa-teardown 2>/dev/null',
                    timeout=15
                )
                self._remover_grub_apparmor()
                self._config['ativo'] = False
                self._salvar()
                return {
                    'sucesso': True,
                    'mensagem': (
                        'AppArmor desativado. '
                        'Reinicie para efeito completo.'
                    )
                }

            elif motor == 'selinux':
                executar_comando(
                    'setenforce 0 2>/dev/null',
                    timeout=10
                )
                self._config['ativo'] = False
                self._salvar()
                return {
                    'sucesso': True,
                    'mensagem': 'SELinux em modo permissivo.'
                }

            return {
                'sucesso': False,
                'erro': 'Nenhum motor encontrado'
            }
        except Exception as e:
            logger.error(f"selinux desativar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ════════════════════════════════════════════════════
    # GERENCIAR PERFIS
    # ════════════════════════════════════════════════════

    def listar_perfis(self) -> list:
        return self._listar_perfis_aa()

    def gerenciar_perfil(
        self, perfil: str, acao: str
    ) -> dict:
        try:
            perfil = str(perfil or '')
            if not re.fullmatch(r'[A-Za-z0-9._-]{1,100}', perfil):
                return {'sucesso': False, 'erro': 'Nome de perfil inválido'}
            path = f'/etc/apparmor.d/{perfil}'
            if not os.path.isfile(path):
                return {'sucesso': False, 'erro': 'Perfil não encontrado'}
            ferramentas = {
                'enforce': 'aa-enforce',
                'complain': 'aa-complain',
                'disable': 'aa-disable',
            }
            ferr = ferramentas.get(acao)
            if not ferr:
                return {'sucesso': False, 'erro': 'Ação inválida'}
            r = executar_comando([ferr, path], timeout=30)
            if r['sucesso']:
                return {'sucesso': True,
                        'mensagem': f'Perfil {perfil}: {acao} aplicado'}
            return {'sucesso': False, 'erro': r.get('erro', 'Falha')}
        except Exception as e:
            logger.error(f"selinux gerenciar_perfil: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ════════════════════════════════════════════════════
    # GRUB
    # ════════════════════════════════════════════════════

    def _configurar_grub_apparmor(self):
        try:
            grub_file = '/etc/default/grub'
            if not os.path.exists(grub_file):
                return

            with open(grub_file, 'r') as f:
                conteudo = f.read()

            param = 'apparmor=1 security=apparmor'
            if param in conteudo:
                return

            novo = re.sub(
                r'(GRUB_CMDLINE_LINUX="[^"]*)"',
                lambda m: (
                    m.group(0)[:-1] + f' {param}"'
                ),
                conteudo
            )

            if novo == conteudo:
                novo += (
                    f'\nGRUB_CMDLINE_LINUX="{param}"\n'
                )

            escrever_arquivo(grub_file, novo, 0o644)
            self._config['grub_adicionado'] = True
            self._salvar()

            executar_comando(['update-grub'], timeout=60)
            logger.info("GRUB configurado para AppArmor")

        except Exception as e:
            logger.error(
                f"_configurar_grub_apparmor: {e}"
            )

    def _remover_grub_apparmor(self):
        try:
            grub_file = '/etc/default/grub'
            if not os.path.exists(grub_file):
                return
            if not self._config.get('grub_adicionado'):
                return   # o parâmetro já era do sistema: não mexer

            with open(grub_file, 'r') as f:
                conteudo = f.read()

            novo = conteudo \
                .replace(' apparmor=1 security=apparmor', '') \
                .replace('apparmor=1 security=apparmor', '')

            escrever_arquivo(grub_file, novo, 0o644)
            self._config['grub_adicionado'] = False
            self._salvar()
            executar_comando(['update-grub'], timeout=60)
        except Exception as e:
            logger.error(
                f"_remover_grub_apparmor: {e}"
            )
