#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sistema Autônomo - RRFS Proteção OS
VERSÃO COMPLETA COM INTEGRAÇÃO DE LOGS E SERVIÇOS
"""

import os
import re
import json
import logging
import threading
import time
from datetime import datetime, timedelta

from modulos.utils import executar_comando

logger = logging.getLogger('RRFS.Autonomo')


class SistemaAutonomo:

    def __init__(self, base_dir: str, modulos: dict):
        self.base_dir  = base_dir
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'autonomo.json'
        )
        self._config     = self._carregar()
        self._executando = False
        self._lock       = threading.Lock()

        # Referências aos módulos
        self.av      = modulos.get('antivirus')
        self.selinux = modulos.get('selinux')
        self.fw      = modulos.get('firewall')
        self.dns     = modulos.get('dns')
        self.upd     = modulos.get('atualizacoes')
        self.lock_sys = modulos.get('lock')
        self.notif   = modulos.get('notificacoes')
        self.logs    = modulos.get('logs')
        self.servicos = modulos.get('servicos')

    def _carregar(self) -> dict:
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"autonomo carregar: {e}")
        return {
            'ultima_verificacao': '--',
            'ultimas_acoes':      [],
            'ssd_detectado':      False,
            'trim_habilitado':    False,
            'alertas_pendentes':  [],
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
            logger.error(f"autonomo salvar: {e}")

    def verificar_e_corrigir(self) -> dict:
        """
        Executa todas as verificações e correções.
        Chamado a cada 30 minutos.
        """
        if self._executando:
            return {
                'sucesso': False,
                'erro': 'Verificação já em andamento'
            }

        self._executando = True
        acoes = []
        alertas = []

        try:
            logger.info("=== Verificação Autônoma Iniciada ===")

            # 1. Verificar usuários sem sudo
            r = self._verificar_usuarios()
            if r['acoes']:
                acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            # 2. Verificar antivírus
            r = self._verificar_antivirus()
            if r['acoes']:
                acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            # 3. Verificar AppArmor
            r = self._verificar_apparmor()
            if r['acoes']:
                acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            # 4. Verificar Firewall
            r = self._verificar_firewall()
            if r['acoes']:
                acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            # 5. Verificar DNS
            r = self._verificar_dns()
            if r['acoes']:
                acoes.extend(r['acoes'])

            # 6. Verificar SSD e TRIM
            r = self._verificar_ssd_trim()
            if r['acoes']:
                acoes.extend(r['acoes'])

            # 7. Verificar fragmentação
            r = self._verificar_fragmentacao()
            if r['acoes']:
                acoes.extend(r['acoes'])

            # 8. Verificar atualizações críticas
            r = self._verificar_atualizacoes_criticas()
            if r['acoes']:
                acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            # 9. Verificar serviços críticos (NOVO)
            r = self._verificar_servicos_criticos()
            if r['acoes']:
                acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            # 10. Verificar logs com erro (NOVO)
            r = self._verificar_logs()
            if r['acoes']:
                acoes.extend(r['acoes'])

            # Salvar estado
            self._config['ultima_verificacao'] = \
                datetime.now().strftime('%d/%m/%Y %H:%M')
            self._config['ultimas_acoes'] = acoes[:20]
            self._config['alertas_pendentes'] = alertas
            self._salvar()

            # Enviar notificações se necessário
            if alertas and self.notif:
                self._enviar_alertas(alertas)

            logger.info(
                f"Verificação concluída: "
                f"{len(acoes)} ações, {len(alertas)} alertas"
            )

            return {
                'sucesso': True,
                'acoes':   acoes,
                'alertas': alertas,
            }

        except Exception as e:
            logger.error(f"verificar_e_corrigir: {e}")
            return {'sucesso': False, 'erro': str(e)}
        finally:
            self._executando = False

    # ════════════════════════════════════════════════════
    # VERIFICAÇÕES
    # ════════════════════════════════════════════════════

    def _verificar_usuarios(self) -> dict:
        """Verifica usuários com sudo."""
        acoes = []
        alerta = None
        try:
            r = executar_comando(
                'awk -F: \'$3 >= 1000 && $3 < 65534 '
                '{print $1":"$3":"$4}\' /etc/passwd',
                timeout=10
            )
            if not r['sucesso']:
                return {'acoes': acoes}

            usuarios_com_sudo = []
            for linha in r['saida'].splitlines():
                if not linha.strip():
                    continue
                partes = linha.split(':')
                usuario = partes[0]

                r_grupos = executar_comando(
                    f'groups {usuario} 2>/dev/null',
                    timeout=5
                )
                grupos = r_grupos.get('saida', '').lower()

                if 'sudo' in grupos or 'wheel' in grupos:
                    usuarios_com_sudo.append(usuario)
                    acoes.append(
                        f"⚠️ Usuário {usuario} tem sudo"
                    )

            if usuarios_com_sudo:
                alerta = {
                    'tipo': 'warning',
                    'titulo': 'Usuários com sudo detectados',
                    'mensagem': (
                        f'{len(usuarios_com_sudo)} usuário(s) '
                        f'têm privilégios sudo. '
                        f'Isso reduz a segurança do sistema.'
                    ),
                    'usuarios': usuarios_com_sudo,
                }

            return {'acoes': acoes, 'alerta': alerta}

        except Exception as e:
            logger.error(f"_verificar_usuarios: {e}")
            return {'acoes': acoes}

    def _verificar_antivirus(self) -> dict:
        """Verifica ClamAV."""
        acoes = []
        alerta = None
        try:
            if not self.av:
                return {'acoes': acoes}

            status = self.av.obter_status()

            if not status.get('instalado'):
                acoes.append('❌ ClamAV não instalado')
                alerta = {
                    'tipo': 'critical',
                    'titulo': 'Antivírus não instalado',
                    'mensagem': (
                        'O sistema está sem proteção '
                        'contra vírus. Instale o ClamAV.'
                    ),
                }
                return {'acoes': acoes, 'alerta': alerta}

            if not status.get('daemon_ativo'):
                acoes.append('⚠️ ClamAV daemon inativo')
                r = executar_comando(
                    'systemctl start clamav-daemon',
                    timeout=30
                )
                if r['sucesso']:
                    acoes.append('✅ ClamAV daemon iniciado')
                    logger.info("ClamAV daemon iniciado automaticamente")

            return {'acoes': acoes, 'alerta': alerta}

        except Exception as e:
            logger.error(f"_verificar_antivirus: {e}")
            return {'acoes': acoes}

    def _verificar_apparmor(self) -> dict:
        """Verifica AppArmor."""
        acoes = []
        alerta = None
        try:
            if not self.selinux:
                return {'acoes': acoes}

            status = self.selinux.obter_status()

            if not status.get('ativo'):
                acoes.append('⚠️ AppArmor inativo')
                alerta = {
                    'tipo': 'warning',
                    'titulo': 'AppArmor desativado',
                    'mensagem': (
                        'O isolamento de processos está '
                        'desativado. Ative o AppArmor.'
                    ),
                }

            return {'acoes': acoes, 'alerta': alerta}

        except Exception as e:
            logger.error(f"_verificar_apparmor: {e}")
            return {'acoes': acoes}

    def _verificar_firewall(self) -> dict:
        """Verifica Firewall."""
        acoes = []
        alerta = None
        try:
            if not self.fw:
                return {'acoes': acoes}

            status = self.fw.obter_status()

            if not status.get('ativo'):
                acoes.append('❌ Firewall inativo')
                alerta = {
                    'tipo': 'critical',
                    'titulo': 'Firewall desativado',
                    'mensagem': (
                        'O sistema está sem proteção de rede! '
                        'Ative o firewall imediatamente.'
                    ),
                }

            return {'acoes': acoes, 'alerta': alerta}

        except Exception as e:
            logger.error(f"_verificar_firewall: {e}")
            return {'acoes': acoes}

    def _verificar_dns(self) -> dict:
        """Verifica DNS."""
        acoes = []
        try:
            if not self.dns:
                return {'acoes': acoes}

            status = self.dns.obter_status()

            if not status.get('consistente'):
                acoes.append('⚠️ DNS inconsistente')
                self.dns.verificar_e_corrigir()
                acoes.append('✅ DNS corrigido')

            return {'acoes': acoes}

        except Exception as e:
            logger.error(f"_verificar_dns: {e}")
            return {'acoes': acoes}

    def _verificar_ssd_trim(self) -> dict:
        """Detecta SSD e habilita TRIM."""
        acoes = []
        try:
            r = executar_comando(
                'lsblk -d -o NAME,ROTA 2>/dev/null | '
                'grep "\\s0$" | awk \'{print $1}\'',
                timeout=10
            )
            if not r['sucesso'] or not r['saida']:
                self._config['ssd_detectado'] = False
                self._salvar()
                return {'acoes': acoes}

            ssds = [
                s.strip() for s in r['saida'].splitlines()
                if s.strip()
            ]
            if not ssds:
                self._config['ssd_detectado'] = False
                self._salvar()
                return {'acoes': acoes}

            self._config['ssd_detectado'] = True
            acoes.append(f'💾 SSD detectado: {", ".join(ssds)}')

            r_timer = executar_comando(
                'systemctl is-enabled fstrim.timer 2>/dev/null',
                timeout=5
            )
            if 'enabled' not in r_timer.get('saida', ''):
                executar_comando(
                    'systemctl enable fstrim.timer',
                    timeout=10
                )
                executar_comando(
                    'systemctl start fstrim.timer',
                    timeout=10
                )
                acoes.append('✅ TRIM habilitado (fstrim.timer)')
                self._config['trim_habilitado'] = True
                logger.info("TRIM automático habilitado para SSD")
            else:
                self._config['trim_habilitado'] = True

            self._salvar()
            return {'acoes': acoes}

        except Exception as e:
            logger.error(f"_verificar_ssd_trim: {e}")
            return {'acoes': acoes}

    def _verificar_fragmentacao(self) -> dict:
        """Verifica fragmentação em partições ext4."""
        acoes = []
        try:
            r = executar_comando(
                'df -t ext4 --output=target 2>/dev/null | '
                'tail -n +2',
                timeout=10
            )
            if not r['sucesso']:
                return {'acoes': acoes}

            for particao in r['saida'].splitlines():
                particao = particao.strip()
                if not particao or particao in ('/boot',):
                    continue

                r_frag = executar_comando(
                    f'e4defrag -c {particao} 2>/dev/null | '
                    f'grep "fragmentation score"',
                    timeout=30
                )
                if not r_frag['sucesso']:
                    continue

                match = re.search(
                    r'(\d+)%',
                    r_frag['saida']
                )
                if match:
                    frag_pct = int(match.group(1))
                    if frag_pct > 10:
                        acoes.append(
                            f'⚠️ {particao} fragmentado {frag_pct}%'
                        )

            return {'acoes': acoes}

        except Exception as e:
            logger.error(f"_verificar_fragmentacao: {e}")
            return {'acoes': acoes}

    def _verificar_atualizacoes_criticas(self) -> dict:
        """Verifica atualizações de segurança."""
        acoes = []
        alerta = None
        try:
            r = executar_comando(
                'apt-get -s upgrade 2>/dev/null | '
                'grep -i security | wc -l',
                timeout=30
            )
            if not r['sucesso']:
                return {'acoes': acoes}

            seg_count = int(r['saida'].strip() or '0')
            if seg_count > 0:
                acoes.append(
                    f'⚠️ {seg_count} atualização(ões) '
                    f'de segurança disponível(eis)'
                )
                alerta = {
                    'tipo': 'warning',
                    'titulo': 'Atualizações de segurança',
                    'mensagem': (
                        f'{seg_count} atualização(ões) de '
                        f'segurança disponível(eis). '
                        f'Atualize o sistema em breve.'
                    ),
                }

            return {'acoes': acoes, 'alerta': alerta}

        except Exception as e:
            logger.error(
                f"_verificar_atualizacoes_criticas: {e}"
            )
            return {'acoes': acoes}

    def _verificar_servicos_criticos(self) -> dict:
        """
        NOVO: Verifica e reinicia serviços críticos.
        """
        acoes = []
        alerta = None
        try:
            if not self.servicos:
                return {'acoes': acoes}

            r = self.servicos.verificar_servicos_criticos()

            if r.get('sucesso') and r.get('acoes'):
                acoes.extend(r['acoes'])

                if len(r['acoes']) > 0:
                    alerta = {
                        'tipo': 'warning',
                        'titulo': 'Serviços críticos corrigidos',
                        'mensagem': (
                            f'{len(r["acoes"])} serviço(s) crítico(s) '
                            f'foram reiniciados ou reinstalados automaticamente.'
                        ),
                    }

            return {'acoes': acoes, 'alerta': alerta}

        except Exception as e:
            logger.error(f"_verificar_servicos_criticos: {e}")
            return {'acoes': acoes}

    def _verificar_logs(self) -> dict:
        """
        NOVO: Verifica logs com muitos erros e renomeia.
        """
        acoes = []
        try:
            if not self.logs:
                return {'acoes': acoes}

            r = self.logs.monitorar_logs()

            if r.get('sucesso') and r.get('renomeados'):
                for log in r['renomeados']:
                    acoes.append(
                        f'📋 Log renomeado (erros): '
                        f'{os.path.basename(log)}'
                    )

            return {'acoes': acoes}

        except Exception as e:
            logger.error(f"_verificar_logs: {e}")
            return {'acoes': acoes}

    # ════════════════════════════════════════════════════
    # NOTIFICAÇÕES
    # ════════════════════════════════════════════════════

    def _enviar_alertas(self, alertas: list):
        """Envia alertas via notificações KDE."""
        try:
            if not self.notif:
                return

            for alerta in alertas:
                tipo = alerta.get('tipo', 'info')
                if tipo not in ('critical', 'warning'):
                    continue

                self.notif.enviar(
                    titulo=alerta.get('titulo', 'RRFS Proteção'),
                    mensagem=alerta.get('mensagem', ''),
                    urgencia=tipo,
                )

        except Exception as e:
            logger.error(f"_enviar_alertas: {e}")

    # ════════════════════════════════════════════════════
    # STATUS
    # ════════════════════════════════════════════════════

    def obter_status(self) -> dict:
        """Retorna estado das verificações autônomas."""
        return {
            'executando':         self._executando,
            'ultima_verificacao': self._config.get(
                'ultima_verificacao', '--'
            ),
            'ultimas_acoes':      self._config.get(
                'ultimas_acoes', []
            )[:10],
            'alertas_pendentes':  self._config.get(
                'alertas_pendentes', []
            ),
            'ssd_detectado':      self._config.get(
                'ssd_detectado', False
            ),
            'trim_habilitado':    self._config.get(
                'trim_habilitado', False
            ),
        }

    # ════════════════════════════════════════════════════
    # THREAD DE MONITORAMENTO
    # ════════════════════════════════════════════════════

    def iniciar_monitoramento(self):
        """
        Inicia thread de monitoramento contínuo.
        Executa verificações a cada 30 minutos.
        """
        def _loop():
            logger.info(
                "Sistema Autônomo iniciado "
                "(verificações a cada 30 min)"
            )
            while True:
                try:
                    time.sleep(1800)  # 30 minutos
                    self.verificar_e_corrigir()
                except Exception as e:
                    logger.error(f"loop autonomo: {e}")

        threading.Thread(
            target=_loop, daemon=True, name='AutonomoThread'
        ).start()
