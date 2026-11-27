#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Atualizações - RRFS Proteção OS
VERSÃO 2.0 - Sistema Inteligente de Atualização:
  - Detecta se precisa atualizar (sem depender de horário)
  - Atualiza após boot se passou tempo suficiente
  - Atualiza quando sistema está idle
  - Atualiza quando autônomo detecta pendentes
  - Cron como fallback (não como dependência)
"""

import os
import json
import shutil
import logging
import threading
import time
from datetime import datetime, timedelta

from modulos.utils import (
    executar_comando,
    obter_usuarios_sistema,
    salvar_json,
    em_bateria,
    LOCK_PACOTES,
)
from modulos.flatpak_manager import FlatpakManager

logger = logging.getLogger('RRFS.Atualizacoes')


class AtualizacoesManager:

    # Intervalo mínimo entre atualizações (horas)
    INTERVALO_MINIMO_H = 6

    def __init__(self, base_dir: str):
        self.base_dir  = base_dir
        self._cfg_path = os.path.join(
            base_dir, 'dados', 'atualizacoes_config.json'
        )
        self._config        = self._carregar()
        self._atualizando   = False
        self._update_info: dict = {}
        self._lock          = threading.Lock()
        self._cache_pend: dict = {}

    # ════════════════════════════════════════════════════
    # CONFIG
    # ════════════════════════════════════════════════════

    def _carregar(self) -> dict:
        try:
            if os.path.exists(self._cfg_path):
                with open(self._cfg_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"upd carregar: {e}")
        return {
            'auto_debian':       True,
            'auto_flatpak':      True,
            'intervalo_h':       24,
            'ultimo_debian':     '--',
            'ultimo_debian_iso': None,
            'ultimo_flatpak':    '--',
            'ultimo_flatpak_iso': None,
            'historico':         [],
        }

    def _salvar(self):
        salvar_json(self._cfg_path, self._config)

    def _registrar_historico(
        self, tipo: str, resultado: str,
        motivo: str = 'manual'
    ):
        try:
            hist = self._config.get('historico', [])
            hist.insert(0, {
                'tipo':      tipo,
                'resultado': resultado,
                'motivo':    motivo,
                'data':      datetime.now().isoformat(),
            })
            self._config['historico'] = hist[:50]
            self._salvar()
        except Exception as e:
            logger.error(f"upd historico: {e}")

    # ════════════════════════════════════════════════════
    # LÓGICA INTELIGENTE - VERIFICAR SE PRECISA ATUALIZAR
    # ════════════════════════════════════════════════════

    def _horas_desde_ultimo(self, tipo: str) -> float:
        """
        Retorna quantas horas se passaram desde
        o último update do tipo informado.
        Retorna 9999 se nunca foi atualizado.
        """
        chave = f'ultimo_{tipo}_iso'
        ultimo_iso = self._config.get(chave)
        if not ultimo_iso:
            return 9999.0
        try:
            ultimo_dt = datetime.fromisoformat(ultimo_iso)
            delta = datetime.now() - ultimo_dt
            return delta.total_seconds() / 3600
        except Exception:
            return 9999.0

    def precisa_atualizar_debian(self) -> bool:
        """
        Retorna True se o Debian precisa de atualização.
        Critérios:
        1. Auto-update está ativado
        2. Passou mais do que intervalo configurado
        3. Há pacotes pendentes
        """
        if not self._config.get('auto_debian', True):
            return False
        intervalo = self._config.get(
            'intervalo_h', 24
        )
        horas = self._horas_desde_ultimo('debian')
        if horas < intervalo:
            logger.debug(
                f"Debian: {horas:.1f}h desde último "
                f"update (mínimo: {intervalo}h)"
            )
            return False
        return True

    def precisa_atualizar_flatpak(self) -> bool:
        """
        Retorna True se o Flatpak precisa de atualização.
        """
        if not self._config.get('auto_flatpak', True):
            return False
        intervalo = self._config.get(
            'intervalo_h', 24
        )
        horas = self._horas_desde_ultimo('flatpak')
        if horas < intervalo:
            logger.debug(
                f"Flatpak: {horas:.1f}h desde último "
                f"update (mínimo: {intervalo}h)"
            )
            return False
        return True

    def _sistema_idle(self, minutos: int = 10) -> bool:
        """
        Ocioso = sem sessão gráfica ativa, OU a sessão marcou IdleHint,
        OU carga baixa. (xprintidle não funciona como root/sem DISPLAY.)
        """
        try:
            r = executar_comando(
                ['loginctl', 'list-sessions', '--no-legend'], timeout=5
            )
            if r['sucesso'] and r['saida']:
                graficas_ativas = 0
                todas_idle = True
                for linha in r['saida'].splitlines():
                    partes = linha.split()
                    if not partes:
                        continue
                    rs = executar_comando([
                        'loginctl', 'show-session', partes[0],
                        '-p', 'Type', '-p', 'State', '-p', 'IdleHint'
                    ], timeout=5)
                    info = dict(
                        l.split('=', 1) for l in rs['saida'].splitlines()
                        if '=' in l
                    )
                    if info.get('Type') in ('x11', 'wayland') and \
                            info.get('State') == 'active':
                        graficas_ativas += 1
                        if info.get('IdleHint') != 'yes':
                            todas_idle = False
                if graficas_ativas == 0 or todas_idle:
                    return True

            r2 = executar_comando(['cat', '/proc/loadavg'], timeout=3)
            if r2['sucesso']:
                return float(r2['saida'].split()[0]) < 0.5
            return True
        except Exception:
            return True

    def _verificar_atualizacao_ao_ligar(self):
        """
        Chamado no boot/início do sistema.
        Aguarda 2 minutos (sistema estabilizar)
        depois verifica e atualiza se necessário.
        """
        def _verificar():
            logger.info(
                "Boot detectado - aguardando 2min "
                "para verificar atualizações..."
            )
            time.sleep(120)  # 2 minutos para o sistema estabilizar

            try:
                debian_ok  = False
                flatpak_ok = False

                if self.precisa_atualizar_debian():
                    horas = self._horas_desde_ultimo('debian')
                    logger.info(
                        f"🔄 Boot: Debian desatualizado "
                        f"({horas:.1f}h) - atualizando..."
                    )
                    self.atualizar_debian(
                        motivo='boot_automatico'
                    )
                    debian_ok = True
                    # Aguardar Debian terminar antes do Flatpak
                    time.sleep(10)

                if self.precisa_atualizar_flatpak():
                    # Se Debian está atualizando, aguardar
                    if debian_ok:
                        while self._atualizando:
                            time.sleep(30)

                    horas = self._horas_desde_ultimo('flatpak')
                    logger.info(
                        f"🔄 Boot: Flatpak desatualizado "
                        f"({horas:.1f}h) - atualizando..."
                    )
                    self.atualizar_flatpak(
                        motivo='boot_automatico'
                    )
                    flatpak_ok = True

                if not debian_ok and not flatpak_ok:
                    logger.info(
                        "Boot: Sistema atualizado, "
                        "nenhuma ação necessária."
                    )

            except Exception as e:
                logger.error(
                    f"_verificar_atualizacao_ao_ligar: {e}"
                )

        threading.Thread(
            target=_verificar,
            daemon=True,
            name='BootUpdateCheck'
        ).start()

    def iniciar_monitoramento_inteligente(
        self, callback_destravar=None
    ):
        """
        Thread principal do sistema inteligente.
        Verifica periodicamente se precisa atualizar,
        sem depender de horários fixos.

        Estratégia:
        1. A cada 30min verifica se passou o intervalo
        2. Se precisa atualizar E sistema está idle → atualiza
        3. Se precisa atualizar E não está idle → agenda
        4. No máximo, força atualização após 2x o intervalo
        """
        self._callback_destravar = callback_destravar

        def _loop():
            logger.info(
                "🧠 Monitor inteligente de atualizações iniciado"
            )

            # Verificar no boot
            self._verificar_atualizacao_ao_ligar()

            while True:
                try:
                    time.sleep(1800)  # Verificar a cada 30min

                    if self._atualizando:
                        continue

                    agora     = datetime.now()
                    hora_atual = agora.hour

                    # Não atualizar entre 08:00 e 17:00
                    # (horário de uso ativo)
                    # A menos que esteja muito desatualizado
                    em_horario_ativo = 8 <= hora_atual <= 17

                    # Verificar Debian
                    if self.precisa_atualizar_debian():
                        horas_d = self._horas_desde_ultimo(
                            'debian'
                        )
                        intervalo = self._config.get(
                            'intervalo_h', 24
                        )
                        # Forçar se passou 2x o intervalo
                        forcar = horas_d >= intervalo * 2

                        pode_agora = (
                            not em_horario_ativo or
                            forcar or
                            self._sistema_idle(10)
                        )
                        if em_bateria() and not forcar:
                            pode_agora = False  # notebook na bateria

                        if pode_agora:
                            motivo = (
                                'forcado_atraso' if forcar
                                else 'automatico_idle'
                                if self._sistema_idle()
                                else 'automatico_noturno'
                            )
                            logger.info(
                                f"🔄 Auto-update Debian "
                                f"({horas_d:.1f}h) "
                                f"motivo: {motivo}"
                            )
                            self.atualizar_debian(
                                callback_destravar=callback_destravar,
                                motivo=motivo
                            )
                            # Aguardar terminar
                            time.sleep(60)
                            while self._atualizando:
                                time.sleep(30)

                    # Verificar Flatpak
                    if self.precisa_atualizar_flatpak():
                        horas_f = self._horas_desde_ultimo(
                            'flatpak'
                        )
                        intervalo = self._config.get(
                            'intervalo_h', 24
                        )
                        forcar = horas_f >= intervalo * 2

                        pode_agora = (
                            not em_horario_ativo or
                            forcar or
                            self._sistema_idle(10)
                        )
                        if em_bateria() and not forcar:
                            pode_agora = False  # notebook na bateria

                        if pode_agora:
                            motivo = (
                                'forcado_atraso' if forcar
                                else 'automatico_idle'
                                if self._sistema_idle()
                                else 'automatico_noturno'
                            )
                            logger.info(
                                f"🔄 Auto-update Flatpak "
                                f"({horas_f:.1f}h) "
                                f"motivo: {motivo}"
                            )
                            self.atualizar_flatpak(
                                motivo=motivo
                            )

                except Exception as e:
                    logger.error(
                        f"loop monitor inteligente: {e}"
                    )

        threading.Thread(
            target=_loop,
            daemon=True,
            name='InteligentUpdateMonitor'
        ).start()

    # ════════════════════════════════════════════════════
    # STATUS
    # ════════════════════════════════════════════════════

    def obter_status(self) -> dict:
        try:
            pendentes_debian  = self._verificar_pendentes()
            pendentes_flatpak = \
                self._verificar_flatpak_pendentes()
            usuarios = obter_usuarios_sistema()

            horas_d = self._horas_desde_ultimo('debian')
            horas_f = self._horas_desde_ultimo('flatpak')
            intervalo = self._config.get('intervalo_h', 24)

            return {
                'atualizando':       self._atualizando,
                'update_info':       self._update_info,
                'pendentes_debian':  pendentes_debian,
                'pendentes_flatpak': pendentes_flatpak,
                'auto_debian':       self._config.get(
                    'auto_debian', True
                ),
                'auto_flatpak':      self._config.get(
                    'auto_flatpak', True
                ),
                'intervalo_h':       intervalo,
                'ultimo_debian':     self._config.get(
                    'ultimo_debian', '--'
                ),
                'ultimo_flatpak':    self._config.get(
                    'ultimo_flatpak', '--'
                ),
                'horas_desde_debian':  round(horas_d, 1),
                'horas_desde_flatpak': round(horas_f, 1),
                'precisa_debian':    self.precisa_atualizar_debian(),
                'precisa_flatpak':   self.precisa_atualizar_flatpak(),
                'sistema_idle':      self._sistema_idle(),
                'historico':         self._config.get(
                    'historico', []
                )[:10],
                'usuarios':          [
                    u['nome'] for u in usuarios
                ],
                'timestamp':         datetime.now().isoformat(),
            }
        except Exception as e:
            logger.error(f"upd obter_status: {e}")
            return {
                'atualizando': False,
                'erro': str(e)
            }

    def _verificar_pendentes(self) -> list:
        """Pacotes Debian pendentes (cache de 10 min: apt -s é lento)."""
        ts, dados = self._cache_pend.get('debian', (0, None))
        if dados is not None and time.time() - ts < 600:
            return dados
        try:
            r = executar_comando(
                'apt-get -s upgrade 2>/dev/null | grep "^Inst" | head -30',
                timeout=45
            )
            pacotes = []
            if r['saida']:
                for linha in r['saida'].splitlines():
                    partes = linha.split()
                    if linha.startswith('Inst') and len(partes) >= 2:
                        pacotes.append({'nome': partes[1], 'linha': linha})
            self._cache_pend['debian'] = (time.time(), pacotes)
            return pacotes
        except Exception as e:
            logger.error(f"upd _verificar_pendentes: {e}")
            return []

    def _verificar_flatpak_pendentes(self) -> list:
        ts, dados = self._cache_pend.get('flatpak', (0, None))
        if dados is not None and time.time() - ts < 600:
            return dados
        try:
            if not shutil.which('flatpak'):
                return []
            r = executar_comando(
                'flatpak remote-ls --updates 2>/dev/null | head -20',
                timeout=45
            )
            atualizacoes = []
            for linha in (r['saida'] or '').splitlines():
                if linha.strip():
                    partes = linha.split()
                    atualizacoes.append({
                        'nome': partes[0] if partes else linha,
                        'linha': linha,
                    })
            self._cache_pend['flatpak'] = (time.time(), atualizacoes)
            return atualizacoes
        except Exception as e:
            logger.error(f"upd _verificar_flatpak_pendentes: {e}")
            return []

    # ════════════════════════════════════════════════════
    # ATUALIZAR DEBIAN
    # ════════════════════════════════════════════════════

    def atualizar_debian(
        self,
        callback_destravar=None,
        motivo: str = 'manual'
    ) -> dict:
        cb = callback_destravar or getattr(
            self, '_callback_destravar', None
        )
        # Lock ANTES da thread: sem condição de corrida entre os
        # vários gatilhos (boot, monitor, autônomo, painel).
        if not LOCK_PACOTES.acquire(blocking=False):
            return {
                'sucesso': False,
                'erro': 'Atualização já em andamento'
            }
        self._atualizando = True

        def _rodar():
            self._update_info = {
                'tipo':      'debian',
                'motivo':    motivo,
                'inicio':    datetime.now().isoformat(),
                'progresso': 'iniciando...',
            }
            destravou = False
            try:
                if cb:
                    self._update_info['progresso'] = 'destravando sistema...'
                    cb(travar=False)
                    destravou = True

                self._update_info['progresso'] = 'apt update...'
                r1 = executar_comando(
                    ['apt-get', 'update', '-qq',
                     '-o', 'DPkg::Lock::Timeout=300'],
                    timeout=300
                )
                if not r1['sucesso']:
                    # Sem rede / mirror fora: NÃO conta como atualizado
                    self._update_info['progresso'] = 'falha no apt update'
                    self._update_info['resultado'] = 'falha'
                    self._registrar_historico('debian', 'falha', motivo)
                    logger.warning(
                        f"apt update falhou: {r1.get('erro','')[:150]}"
                    )
                    return

                self._update_info['progresso'] = 'apt full-upgrade...'
                r2 = executar_comando(
                    ['apt-get', '-y',
                     '-o', 'Dpkg::Options::=--force-confdef',
                     '-o', 'Dpkg::Options::=--force-confold',
                     '-o', 'DPkg::Lock::Timeout=300',
                     'full-upgrade'],
                    timeout=1800
                )

                self._update_info['progresso'] = 'limpando pacotes...'
                executar_comando(
                    ['apt-get', '-y', 'autoremove'], timeout=300
                )
                executar_comando(['apt-get', 'clean'], timeout=60)

                resultado = 'sucesso' if r2['sucesso'] else 'falha'
                agora = datetime.now()
                if r2['sucesso']:
                    self._config['ultimo_debian'] = \
                        agora.strftime('%d/%m/%Y %H:%M')
                    self._config['ultimo_debian_iso'] = agora.isoformat()
                self._registrar_historico('debian', resultado, motivo)
                self._cache_pend.pop('debian', None)
                self._update_info['progresso'] = 'concluído'
                self._update_info['fim']       = agora.isoformat()
                self._update_info['resultado'] = resultado
                logger.info(f"Debian atualizado ({motivo}): {resultado}")

            except Exception as e:
                logger.error(f"upd debian: {e}")
                self._update_info['progresso'] = f'erro: {e}'
                self._update_info['resultado'] = 'erro'
            finally:
                try:
                    if cb and destravou:
                        self._update_info['progresso'] = \
                            'retravando sistema...'
                        cb(travar=True)
                finally:
                    self._atualizando = False
                    LOCK_PACOTES.release()

        threading.Thread(target=_rodar, daemon=True).start()
        return {
            'sucesso': True,
            'mensagem': f'Atualização Debian iniciada ({motivo})!'
        }

    # ════════════════════════════════════════════════════
    # ATUALIZAR FLATPAK
    # ════════════════════════════════════════════════════

    def atualizar_flatpak(
        self, motivo: str = 'manual'
    ) -> dict:
        if not shutil.which('flatpak'):
            return {'sucesso': False, 'erro': 'Flatpak não instalado'}
        if not LOCK_PACOTES.acquire(blocking=False):
            return {
                'sucesso': False,
                'erro': 'Atualização já em andamento'
            }
        self._atualizando = True

        def _rodar():
            self._update_info = {
                'tipo':                'flatpak',
                'motivo':              motivo,
                'inicio':              datetime.now().isoformat(),
                'progresso':           'verificando usuários...',
                'resultados_usuarios': [],
            }
            try:
                usuarios   = obter_usuarios_sistema()
                resultados = []

                self._update_info['progresso'] = \
                    'atualizando flatpak sistema...'
                r_sys = FlatpakManager._atualizar_um(None)
                resultados.append({
                    'usuario': 'sistema',
                    'sucesso': r_sys['sucesso'],
                    'saida':   r_sys['saida'][-200:],
                })

                for usr in usuarios:
                    nome = usr['nome']
                    self._update_info['progresso'] = f'atualizando {nome}...'
                    r_usr = FlatpakManager._atualizar_um(nome)
                    resultados.append({
                        'usuario': nome,
                        'sucesso': r_usr['sucesso'],
                        'saida':   r_usr['saida'][-200:],
                    })
                    logger.info(
                        f"Flatpak {nome}: "
                        f"{'ok' if r_usr['sucesso'] else 'falha'}"
                    )

                self._update_info['resultados_usuarios'] = resultados
                ok = any(r['sucesso'] for r in resultados)
                agora = datetime.now()
                if ok:
                    self._config['ultimo_flatpak'] = \
                        agora.strftime('%d/%m/%Y %H:%M')
                    self._config['ultimo_flatpak_iso'] = agora.isoformat()
                self._registrar_historico(
                    'flatpak', 'sucesso' if ok else 'falha', motivo
                )
                self._cache_pend.pop('flatpak', None)
                self._update_info['progresso'] = 'concluído'
                self._update_info['fim'] = agora.isoformat()
                logger.info(f"Flatpak atualizado ({motivo})")
            except Exception as e:
                logger.error(f"upd flatpak: {e}")
                self._update_info['progresso'] = f'erro: {e}'
            finally:
                self._atualizando = False
                LOCK_PACOTES.release()

        threading.Thread(target=_rodar, daemon=True).start()
        return {
            'sucesso': True,
            'mensagem': f'Atualização Flatpak iniciada ({motivo})!'
        }

    def status_atualizacao(self) -> dict:
        return {
            'ativo': self._atualizando,
            **self._update_info
        }

    # ════════════════════════════════════════════════════
    # CONFIGURAR AUTO
    # ════════════════════════════════════════════════════

    def configurar_auto(
        self,
        auto_debian:  bool,
        auto_flatpak: bool,
        intervalo_h:  int = 24
    ) -> dict:
        try:
            self._config['auto_debian']  = auto_debian
            self._config['auto_flatpak'] = auto_flatpak
            self._config['intervalo_h']  = max(
                self.INTERVALO_MINIMO_H, intervalo_h
            )
            self._salvar()
            # Cron como fallback
            self._configurar_cron()
            return {
                'sucesso': True,
                'mensagem': (
                    f'Configurado: auto-update a cada '
                    f'{intervalo_h}h (mínimo: '
                    f'{self.INTERVALO_MINIMO_H}h)'
                )
            }
        except Exception as e:
            logger.error(f"upd configurar_auto: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def _configurar_cron(self):
        """
        O cron de fallback foi REMOVIDO: rodava apt/flatpak sem passar
        pelo lock do sistema (falhava com arquivos imutáveis, podendo
        deixar pacotes pela metade) e competia com o monitor interno.
        Este método apenas apaga o arquivo de versões anteriores.
        """
        try:
            for f in ('/etc/cron.d/rrfs-atualizacoes',):
                if os.path.exists(f):
                    os.remove(f)
                    logger.info(f"Cron legado removido: {f}")
        except Exception as e:
            logger.error(f"upd _configurar_cron: {e}")


    # ════════════════════════════════════════════════════
    # VERIFICAÇÃO FORÇADA (chamada pelo autônomo)
    # ════════════════════════════════════════════════════

    def verificar_e_atualizar_se_necessario(
        self, callback_destravar=None
    ) -> dict:
        """
        Chamado pelo SistemaAutonomo a cada 30min.
        Verifica se precisa atualizar e executa.
        """
        resultado = {
            'debian':  False,
            'flatpak': False,
            'motivo':  None,
        }

        try:
            if self._atualizando:
                return resultado

            debian_necessario  = self.precisa_atualizar_debian()
            flatpak_necessario = self.precisa_atualizar_flatpak()

            if not debian_necessario and not flatpak_necessario:
                return resultado

            # Verificar se pode atualizar agora
            idle = self._sistema_idle(5)
            hora = datetime.now().hour
            noturno = hora < 7 or hora >= 22

            pode_agora = idle or noturno
            if em_bateria():
                pode_agora = False  # notebook na bateria

            if not pode_agora:
                horas_d = self._horas_desde_ultimo('debian')
                horas_f = self._horas_desde_ultimo('flatpak')
                intervalo = self._config.get('intervalo_h', 24)

                # Forçar se passou 2x o intervalo
                forcar_d = horas_d >= intervalo * 2
                forcar_f = horas_f >= intervalo * 2

                if not forcar_d and not forcar_f:
                    logger.info(
                        "Autonomo: precisa atualizar mas "
                        "sistema em uso - aguardando idle"
                    )
                    return resultado

            if debian_necessario:
                horas_d = self._horas_desde_ultimo('debian')
                motivo  = (
                    'autonomo_idle'   if idle
                    else 'autonomo_noturno' if noturno
                    else 'autonomo_forcado'
                )
                logger.info(
                    f"Autônomo: atualizando Debian "
                    f"({horas_d:.1f}h) - {motivo}"
                )
                self.atualizar_debian(
                    callback_destravar=callback_destravar,
                    motivo=motivo
                )
                resultado['debian'] = True
                resultado['motivo'] = motivo

                # Aguardar Debian antes do Flatpak
                time.sleep(10)
                while self._atualizando:
                    time.sleep(30)

            if flatpak_necessario:
                horas_f = self._horas_desde_ultimo('flatpak')
                motivo  = (
                    'autonomo_idle'   if idle
                    else 'autonomo_noturno' if noturno
                    else 'autonomo_forcado'
                )
                logger.info(
                    f"Autônomo: atualizando Flatpak "
                    f"({horas_f:.1f}h) - {motivo}"
                )
                self.atualizar_flatpak(motivo=motivo)
                resultado['flatpak'] = True

            return resultado

        except Exception as e:
            logger.error(
                f"verificar_e_atualizar_se_necessario: {e}"
            )
            return resultado
