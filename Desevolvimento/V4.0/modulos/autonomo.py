#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sistema Autônomo - RRFS Proteção OS
VERSÃO 2.0 - Integrado com sistema inteligente de updates
"""

import os
import re
import json
import logging
import threading
import time
from datetime import datetime

from modulos.utils import executar_comando, salvar_json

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

        self.av       = modulos.get('antivirus')
        self.selinux  = modulos.get('selinux')
        self.fw       = modulos.get('firewall')
        self.dns      = modulos.get('dns')
        self.upd      = modulos.get('atualizacoes')
        self.lock_sys = modulos.get('lock')
        self.notif    = modulos.get('notificacoes')
        self.logs     = modulos.get('logs')
        self.servicos = modulos.get('servicos')
        self.ramdisk  = modulos.get('ramdisk')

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
        salvar_json(self._cfg_path, self._config)

    def verificar_e_corrigir(self) -> dict:
        if not self._lock.acquire(blocking=False):
            return {
                'sucesso': False,
                'erro': 'Verificação já em andamento'
            }

        self._executando = True
        acoes   = []
        alertas = []

        try:
            logger.info("=== Verificação Autônoma Iniciada ===")

            # 1. Usuários
            r = self._verificar_usuarios()
            acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            # 2. Antivírus
            r = self._verificar_antivirus()
            acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            # 3. AppArmor
            r = self._verificar_apparmor()
            acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            # 4. Firewall
            r = self._verificar_firewall()
            acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            # 5. DNS
            r = self._verificar_dns()
            acoes.extend(r['acoes'])

            # 6. SSD/TRIM
            r = self._verificar_ssd_trim()
            acoes.extend(r['acoes'])

            # 7. Fragmentação
            r = self._verificar_fragmentacao()
            acoes.extend(r['acoes'])

            # 8. Atualizações inteligentes
            # (não mais verificação simples - usa o sistema)
            r = self._verificar_atualizacoes_inteligente()
            acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            # 9. Serviços críticos
            r = self._verificar_servicos_criticos()
            acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            # 10. Logs
            r = self._verificar_logs()
            acoes.extend(r['acoes'])

            # 11. RAM disk (idempotente - só age se algo mudou)
            r = self._verificar_ramdisk()
            acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            # 12. Scans agendados + arquivos novos
            r = self._verificar_scans()
            acoes.extend(r['acoes'])
            if r.get('alerta'):
                alertas.append(r['alerta'])

            self._config['ultima_verificacao'] = \
                datetime.now().strftime('%d/%m/%Y %H:%M')
            self._config['ultimas_acoes']      = acoes[:20]
            self._config['alertas_pendentes']  = alertas
            self._salvar()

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
            self._lock.release()

    # ════════════════════════════════════════════════════
    # VERIFICAÇÕES
    # ════════════════════════════════════════════════════

    def _verificar_usuarios(self) -> dict:
        """
        Alerta apenas quando um usuário GANHA permissão de administrador
        (possível escalada de privilégio). Ter sudo, por si só, é normal
        e não gera alerta repetido.
        """
        acoes  = []
        alerta = None
        try:
            membros = set()
            for g in ('sudo', 'wheel', 'admin'):
                rg = executar_comando(['getent', 'group', g], timeout=5)
                if rg['sucesso'] and rg['saida']:
                    partes = rg['saida'].split(':')
                    if len(partes) >= 4:
                        membros.update(
                            m for m in partes[3].split(',') if m
                        )
            membros = sorted(membros)
            antes = self._config.get('usuarios_sudo')
            if antes is not None:
                novos = sorted(set(membros) - set(antes))
                if novos:
                    acoes.append(
                        f"⚠️ Novo administrador: {', '.join(novos)}"
                    )
                    alerta = {
                        'tipo':     'warning',
                        'titulo':   'Novo usuário administrador',
                        'mensagem': (
                            f"{', '.join(novos)} agora pode usar sudo. "
                            f"Se não foi você, verifique o sistema."
                        ),
                        'usuarios': novos,
                    }
            self._config['usuarios_sudo'] = membros
            return {'acoes': acoes, 'alerta': alerta}
        except Exception as e:
            logger.error(f"_verificar_usuarios: {e}")
            return {'acoes': acoes}

    def _verificar_antivirus(self) -> dict:
        acoes  = []
        alerta = None
        try:
            if not self.av:
                return {'acoes': acoes}
            status = self.av.obter_status()
            if not status.get('instalado'):
                acoes.append('❌ ClamAV não instalado')
                alerta = {
                    'tipo':     'critical',
                    'titulo':   'Antivírus não instalado',
                    'mensagem': 'Abra o painel RRFS e instale o ClamAV.',
                }
                return {'acoes': acoes, 'alerta': alerta}
            # Só religa o daemon se o USUÁRIO quer a proteção ativa
            if status.get('protecao_tempo_real') and \
                    not status.get('daemon_ativo'):
                acoes.append('⚠️ ClamAV daemon inativo')
                r = executar_comando(
                    ['systemctl', 'start', 'clamav-daemon'], timeout=60
                )
                if r['sucesso']:
                    acoes.append('✅ ClamAV daemon iniciado')
            return {'acoes': acoes, 'alerta': alerta}
        except Exception as e:
            logger.error(f"_verificar_antivirus: {e}")
            return {'acoes': acoes}

    def _verificar_apparmor(self) -> dict:
        acoes  = []
        alerta = None
        try:
            if not self.selinux:
                return {'acoes': acoes}
            status = self.selinux.obter_status()
            if not status.get('ativo'):
                acoes.append('⚠️ AppArmor inativo')
                alerta = {
                    'tipo':    'warning',
                    'titulo':  'AppArmor desativado',
                    'mensagem': 'Ative o AppArmor.',
                }
            return {'acoes': acoes, 'alerta': alerta}
        except Exception as e:
            logger.error(f"_verificar_apparmor: {e}")
            return {'acoes': acoes}

    def _verificar_firewall(self) -> dict:
        acoes  = []
        alerta = None
        try:
            if not self.fw:
                return {'acoes': acoes}
            status = self.fw.obter_status()
            if not status.get('ativo'):
                acoes.append('❌ Firewall inativo')
                alerta = {
                    'tipo':    'critical',
                    'titulo':  'Firewall desativado',
                    'mensagem': 'Ative o firewall!',
                }
            return {'acoes': acoes, 'alerta': alerta}
        except Exception as e:
            logger.error(f"_verificar_firewall: {e}")
            return {'acoes': acoes}

    def _verificar_dns(self) -> dict:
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
        acoes = []
        try:
            r = executar_comando(
                ['lsblk', '-d', '-n', '-o', 'NAME,ROTA,TYPE'], timeout=10
            )
            ssds = []
            if r['sucesso']:
                for linha in r['saida'].splitlines():
                    p = linha.split()
                    if len(p) >= 3 and p[1] == '0' and p[2] == 'disk' \
                            and not p[0].startswith(('loop', 'zram', 'ram')):
                        ssds.append(p[0])

            self._config['ssd_detectado'] = bool(ssds)
            if not ssds:
                self._salvar()
                return {'acoes': acoes}

            r_t = executar_comando(
                ['systemctl', 'is-enabled', 'fstrim.timer'], timeout=5
            )
            if 'enabled' not in r_t.get('saida', ''):
                executar_comando(
                    ['systemctl', 'enable', '--now', 'fstrim.timer'],
                    timeout=15
                )
                acoes.append('✅ TRIM semanal habilitado (fstrim.timer)')
            self._config['trim_habilitado'] = True
            self._salvar()
            return {'acoes': acoes}

        except Exception as e:
            logger.error(f"_verificar_ssd_trim: {e}")
            return {'acoes': acoes}

    def _verificar_fragmentacao(self) -> dict:
        """Só para HD (ext4). Em SSD não faz sentido. No máx. 1x/semana."""
        acoes = []
        try:
            if self._config.get('ssd_detectado'):
                return {'acoes': acoes}
            ultimo = self._config.get('ultima_frag_iso')
            if ultimo:
                try:
                    if (datetime.now() -
                            datetime.fromisoformat(ultimo)).days < 7:
                        return {'acoes': acoes}
                except Exception:
                    pass
            r = executar_comando(
                ['df', '-t', 'ext4', '--output=target'], timeout=10
            )
            if not r['sucesso']:
                return {'acoes': acoes}
            for p in r['saida'].splitlines()[1:]:
                p = p.strip()
                if not p or p == '/boot':
                    continue
                r_f = executar_comando(['e4defrag', '-c', p], timeout=120)
                m = re.search(
                    r'fragmentation score\s+(\d+)',
                    r_f.get('saida', ''), re.IGNORECASE
                )
                if m and int(m.group(1)) > 30:   # 0-30 = sem problema
                    acoes.append(
                        f'⚠️ {p} fragmentado (score {m.group(1)})'
                    )
            self._config['ultima_frag_iso'] = datetime.now().isoformat()
            self._salvar()
            return {'acoes': acoes}
        except Exception as e:
            logger.error(f"_verificar_fragmentacao: {e}")
            return {'acoes': acoes}

    def _verificar_atualizacoes_inteligente(self) -> dict:
        """
        NOVO: Usa o sistema inteligente de atualizações.
        Não verifica apenas pendentes - verifica SE e
        QUANDO deve atualizar baseado no histórico.
        """
        acoes  = []
        alerta = None
        try:
            if not self.upd:
                return {'acoes': acoes}

            cb = getattr(
                self.lock_sys,
                'callback_atualizacao',
                None
            )
            resultado = \
                self.upd.verificar_e_atualizar_se_necessario(
                    callback_destravar=cb
                )

            if resultado.get('debian'):
                motivo = resultado.get('motivo', '')
                acoes.append(
                    f'🔄 Debian: update iniciado '
                    f'({motivo})'
                )

            if resultado.get('flatpak'):
                motivo = resultado.get('motivo', '')
                acoes.append(
                    f'🔄 Flatpak: update iniciado '
                    f'({motivo})'
                )

            # Verificar pendentes de segurança
            r = executar_comando(
                'apt-get -s upgrade 2>/dev/null | '
                'grep -i security | wc -l',
                timeout=30
            )
            if r['sucesso']:
                seg = int(r['saida'].strip() or '0')
                if seg > 0:
                    acoes.append(
                        f'⚠️ {seg} update(s) de segurança'
                    )
                    alerta = {
                        'tipo':    'warning',
                        'titulo':  'Atualizações de segurança',
                        'mensagem': (
                            f'{seg} atualização(ões) de '
                            f'segurança disponível(eis).'
                        ),
                    }

            return {'acoes': acoes, 'alerta': alerta}

        except Exception as e:
            logger.error(
                f"_verificar_atualizacoes_inteligente: {e}"
            )
            return {'acoes': acoes}

    def _verificar_servicos_criticos(self) -> dict:
        acoes  = []
        alerta = None
        try:
            if not self.servicos:
                return {'acoes': acoes}
            r = self.servicos.verificar_servicos_criticos()
            if r.get('sucesso') and r.get('acoes'):
                acoes.extend(r['acoes'])
                if r['acoes']:
                    alerta = {
                        'tipo':    'warning',
                        'titulo':  'Serviços corrigidos',
                        'mensagem': (
                            f'{len(r["acoes"])} serviço(s) '
                            f'reiniciados automaticamente.'
                        ),
                    }
            return {'acoes': acoes, 'alerta': alerta}
        except Exception as e:
            logger.error(
                f"_verificar_servicos_criticos: {e}"
            )
            return {'acoes': acoes}

    def _verificar_logs(self) -> dict:
        acoes = []
        try:
            if not self.logs:
                return {'acoes': acoes}
            r = self.logs.monitorar_logs()
            if r.get('sucesso') and r.get('renomeados'):
                for log in r['renomeados']:
                    acoes.append(
                        f'📋 Log renomeado: '
                        f'{os.path.basename(log)}'
                    )
            return {'acoes': acoes}
        except Exception as e:
            logger.error(f"_verificar_logs: {e}")
            return {'acoes': acoes}

    def _verificar_ramdisk(self) -> dict:
        acoes  = []
        alerta = None
        try:
            if not self.ramdisk:
                return {'acoes': acoes}
            r = self.ramdisk.verificar_e_aplicar()
            for a in r.get('acoes', []):
                acoes.append(f'🧠 RAM disk: {a}')
            pendente = bool(r.get('pendente_reinicio'))
            if pendente and not self._config.get('ramdisk_avisado'):
                self._config['ramdisk_avisado'] = True
                alerta = {
                    'tipo':     'warning',
                    'titulo':   'Reinicie para ativar o RAM disk',
                    'mensagem': (
                        'Os arquivos temporários passarão a ficar na '
                        'memória no próximo boot (menos desgaste do SSD).'
                    ),
                }
            elif not pendente:
                self._config['ramdisk_avisado'] = False
            return {'acoes': acoes, 'alerta': alerta}
        except Exception as e:
            logger.error(f"_verificar_ramdisk: {e}")
            return {'acoes': acoes}

    def _verificar_scans(self) -> dict:
        acoes  = []
        alerta = None
        try:
            if not self.av or \
                    not hasattr(self.av, 'verificar_scan_agendado'):
                return {'acoes': acoes}
            r = self.av.verificar_scan_agendado()
            acoes.extend(r.get('acoes', []))
            if r.get('ameacas', 0) > 0:
                alerta = {
                    'tipo':     'critical',
                    'titulo':   'Ameaça detectada',
                    'mensagem': (
                        f"{r['ameacas']} arquivo(s) suspeito(s) foram "
                        f"movidos para a quarentena."
                    ),
                }
            return {'acoes': acoes, 'alerta': alerta}
        except Exception as e:
            logger.error(f"_verificar_scans: {e}")
            return {'acoes': acoes}

    # Intervalo mínimo para repetir a MESMA notificação
    _REPETIR_H = {'critical': 12, 'warning': 24}

    def _enviar_alertas(self, alertas: list):
        """Notifica sem spam: o mesmo alerta só reaparece após X horas."""
        try:
            if not self.notif:
                return
            enviados = self._config.setdefault('alertas_enviados', {})
            agora = time.time()
            for k in [k for k, v in enviados.items()
                      if agora - v > 7 * 86400]:
                enviados.pop(k, None)
            for alerta in alertas:
                tipo = alerta.get('tipo', 'info')
                if tipo not in ('critical', 'warning'):
                    continue
                chave = f"{alerta.get('titulo','')}|{alerta.get('mensagem','')}"
                espera = self._REPETIR_H.get(tipo, 24) * 3600
                if agora - enviados.get(chave, 0) < espera:
                    continue
                self.notif.enviar(
                    titulo=alerta.get('titulo', 'RRFS Proteção'),
                    mensagem=alerta.get('mensagem', ''),
                    urgencia=tipo,
                )
                enviados[chave] = agora
            self._salvar()
        except Exception as e:
            logger.error(f"_enviar_alertas: {e}")

    def obter_status(self) -> dict:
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

    def iniciar_monitoramento(self):
        """
        Inicia monitoramento + sistema inteligente
        de atualizações.
        """
        # Iniciar monitor inteligente de atualizações
        if self.upd:
            cb = getattr(
                self.lock_sys,
                'callback_atualizacao',
                None
            )
            self.upd.iniciar_monitoramento_inteligente(
                callback_destravar=cb
            )
            logger.info(
                "🧠 Monitor inteligente de "
                "atualizações iniciado"
            )

        def _loop():
            logger.info(
                "Sistema Autônomo iniciado "
                "(verificações a cada 30min)"
            )
            while True:
                try:
                    time.sleep(1800)
                    self.verificar_e_corrigir()
                except Exception as e:
                    logger.error(f"loop autonomo: {e}")

        threading.Thread(
            target=_loop,
            daemon=True,
            name='AutonomoThread'
        ).start()
