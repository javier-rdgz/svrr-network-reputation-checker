# SVRR/sources/base_source.py

"""
Clase base para fuentes OSINT (BaseSource).

Este módulo define una interfaz común para todas las fuentes (DNSBL/API/Feed) e incluye:
- soporte por tipo de target (IPv4/IPv6/dominio),
- wrappers con manejo unificado de errores y timeouts,
- construcción centralizada de Findings (make_finding),
- SourceContext para pasar configuración runtime (p.ej. auth_key).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from ..core.models import Finding, FindingStatus, FindingType
from ..core.utils import ip_version, now_utc, truncate
from ..core.config_loader import SourceConfig


class SourceConfigError(ValueError):
    """Configuración inválida para una fuente (YAML mal definido, campos faltantes, etc.)."""


class SourceRuntimeError(RuntimeError):
    """Error durante la ejecución de una fuente (respuestas inesperadas, parseo, etc.)."""


@dataclass(frozen=True, slots=True)
class SourceContext:
    """
    Contexto de ejecución por llamada.

    Es *inmutable* (frozen=True) para ser seguro en concurrencia.
    El engine crea uno por ejecución o por fuente, y se lo pasa a check_ip()/check_domain().
    """
    timeout_s: float
    auth_key: str | None = None
    user_agent: str = "SVRR/0.1"
    max_observations_len: int = 280


class BaseSource(ABC):
    """
    Interfaz común para todas las fuentes.

    Diseño thread-safe:
      - Esta clase NO debe almacenar estado mutable que cambie por llamada.
      - Las fuentes dependen solo de su config (inmutable) + ctx (inmutable) + input.

    Flujo estándar:
      - engine llama: source.check_ip(ip, ctx)
      - check_ip:
          1) valida soporte IPv4/IPv6
          2) llama a _check_ip_impl
          3) captura errores comunes y devuelve Finding ERROR/TIMEOUT

    Extensión para dominios:
      - engine puede llamar: source.check_domain(domain, ctx)
      - check_domain:
          1) valida supports.domain
          2) llama a _check_domain_impl (si la fuente lo implementa)
          3) captura errores comunes y devuelve Finding ERROR/TIMEOUT
    """

    def __init__(self, cfg: SourceConfig) -> None:
        self.source_id: str = cfg.source_id
        self.name: str = cfg.name
        self.enabled: bool = cfg.enabled

        self.timeout_s: float = cfg.timeout_s
        self.weight: float = cfg.weight

        self.supports_ipv4: bool = cfg.supports.ipv4
        self.supports_ipv6: bool = cfg.supports.ipv6
        self.supports_domain: bool = cfg.supports.domain

        self.default_finding_type: FindingType = cfg.finding_type


        self.cfg: SourceConfig = cfg

        self._validate_config()



    def _validate_config(self) -> None:
        """
        Validación mínima común.

        Las fuentes concretas pueden sobrescribir y extender esto
        para validar sus campos específicos.
        """
        if not self.source_id:
            raise SourceConfigError("source_id vacío en SourceConfig.")
        if not self.name:
            raise SourceConfigError(f"{self.source_id}: name vacío.")
        if self.timeout_s <= 0:
            raise SourceConfigError(f"{self.source_id}: timeout_s debe ser > 0.")
        if self.weight < 0:
            raise SourceConfigError(f"{self.source_id}: weight no puede ser negativo.")

        if not (self.supports_ipv4 or self.supports_ipv6 or self.supports_domain):
            raise SourceConfigError(
                f"{self.source_id}: supports.ipv4, supports.ipv6 y supports.domain no pueden ser todos false."
            )



    def ip_version(self, ip: str) -> int:
        """Wrapper a core.utils.ip_version (conveniencia para fuentes)."""
        return ip_version(ip)

    def supports_ip(self, ip: str) -> bool:
        """
        True si la fuente soporta la versión de IP (v4/v6).
        Si ip no es válida, devuelve False (el engine normalmente no debería pasar IPs inválidas).
        """
        try:
            v = ip_version(ip)
        except ValueError:
            return False
        if v == 4:
            return self.supports_ipv4
        return self.supports_ipv6

    def _unsupported_reason(self, ip: str) -> str:
        """Mensaje consistente para UNSUPPORTED (IP)."""
        try:
            v = ip_version(ip)
        except ValueError:
            return "IP inválida."
        if v == 4 and not self.supports_ipv4:
            return "La fuente no soporta IPv4."
        if v == 6 and not self.supports_ipv6:
            return "La fuente no soporta IPv6."
        return "No soportado."


    def supports_domain_value(self, domain: str) -> bool:
        """True si la fuente declara soporte para consultar dominios/hosts."""
        _ = domain  
        return self.supports_domain

    def _unsupported_domain_reason(self) -> str:
        return "La fuente no soporta dominios."



    def make_finding(
        self,
        *,
        ip: str,
        status: FindingStatus,
        finding_type: FindingType | None = None,
        evidence: str | None = None,
        observations: str | None = None,
        raw: Any | None = None,
        ctx: SourceContext | None = None,
    ) -> Finding:
        """
        Helper central para construir Findings homogéneos.
        - finding_type: si no se da, usa el default del YAML.
        - evidence/observations se recortan para evitar textos enormes.
        - ctx (opcional) permite truncar observations según ctx.max_observations_len.
        """
        ft = finding_type or self.default_finding_type
        max_obs = ctx.max_observations_len if ctx is not None else self._max_obs_len_default()
        return Finding(
            source_id=self.source_id,
            source_name=self.name,
            ip=ip,
            status=status,
            finding_type=ft,
            evidence=truncate(evidence, 240),
            observations=truncate(observations, max_obs),
            checked_at=now_utc(),
            raw=raw,
        )

    def _max_obs_len_default(self) -> int:

        return 280



    def check_ip(self, ip: str, ctx: SourceContext) -> Finding:
        """
        Método que debe llamar el engine.
        Maneja:
          - UNSUPPORTED si no soporta v4/v6
          - TIMEOUT si se lanza TimeoutError
          - ERROR para cualquier otra excepción
        """
        if not self.supports_ip(ip):
            return self.make_finding(
                ip=ip,
                status=FindingStatus.UNSUPPORTED,
                observations=self._unsupported_reason(ip),
                raw={"ip": ip},
                ctx=ctx,
            )

        try:
            finding = self._check_ip_impl(ip, ctx)


            if finding.source_id != self.source_id or finding.source_name != self.name:
                finding = Finding(
                    source_id=self.source_id,
                    source_name=self.name,
                    ip=ip,
                    status=finding.status,
                    finding_type=finding.finding_type or self.default_finding_type,
                    evidence=truncate(finding.evidence, 240),
                    observations=truncate(finding.observations, ctx.max_observations_len),
                    checked_at=finding.checked_at,
                    raw=finding.raw,
                )


            if finding.finding_type is None:  
                finding.finding_type = self.default_finding_type  

            return finding

        except TimeoutError as e:
            return self.make_finding(
                ip=ip,
                status=FindingStatus.TIMEOUT,
                observations=str(e),
                raw={"error": "timeout"},
                ctx=ctx,
            )
        except Exception as e:
            msg = f"{type(e).__name__}: {e}"
            return self.make_finding(
                ip=ip,
                status=FindingStatus.ERROR,
                observations=msg,
                raw={"error": type(e).__name__},
                ctx=ctx,
            )

    @abstractmethod
    def _check_ip_impl(self, ip: str, ctx: SourceContext) -> Finding:
        """
        Implementación específica de cada fuente.

        Debe devolver un Finding con:
          - status HIT o CLEAN normalmente
          - finding_type real si lo puede inferir, si no, dejar el default (o usar make_finding sin pasar finding_type)
          - evidence/observations/raw opcionales
        Recomendación: usa self.make_finding(...) para mantener consistencia.
        """
        raise NotImplementedError



    def check_domain(self, domain: str, ctx: SourceContext) -> Finding:
        """
        Método opcional para fuentes que soporten consultar por dominio/host.
        - Si supports.domain=false => devuelve UNSUPPORTED.
        - Si la fuente no implementa _check_domain_impl => devuelve SKIPPED.
        """
        if not self.supports_domain_value(domain):
            return self.make_finding(
                ip=domain,
                status=FindingStatus.UNSUPPORTED,
                observations=self._unsupported_domain_reason(),
                raw={"domain": domain},
                ctx=ctx,
            )

        try:
            finding = self._check_domain_impl(domain, ctx)

            if finding.source_id != self.source_id or finding.source_name != self.name:
                finding = Finding(
                    source_id=self.source_id,
                    source_name=self.name,
                    ip=domain,
                    status=finding.status,
                    finding_type=finding.finding_type or self.default_finding_type,
                    evidence=truncate(finding.evidence, 240),
                    observations=truncate(finding.observations, ctx.max_observations_len),
                    checked_at=finding.checked_at,
                    raw=finding.raw,
                )

            if finding.finding_type is None:  
                finding.finding_type = self.default_finding_type  

            return finding

        except NotImplementedError:
            return self.make_finding(
                ip=domain,
                status=FindingStatus.SKIPPED,
                observations="La fuente declara supports.domain=true pero no implementa check_domain.",
                raw={"domain": domain, "reason": "not_implemented"},
                ctx=ctx,
            )
        except TimeoutError as e:
            return self.make_finding(
                ip=domain,
                status=FindingStatus.TIMEOUT,
                observations=str(e),
                raw={"error": "timeout"},
                ctx=ctx,
            )
        except Exception as e:
            msg = f"{type(e).__name__}: {e}"
            return self.make_finding(
                ip=domain,
                status=FindingStatus.ERROR,
                observations=msg,
                raw={"error": type(e).__name__},
                ctx=ctx,
            )

    def _check_domain_impl(self, domain: str, ctx: SourceContext) -> Finding:
        """
        Implementación específica para dominio/host.

        Por defecto no está implementado para no obligar a todas las fuentes.
        Las fuentes con supports.domain=true deberían sobreescribirlo.
        """
        raise NotImplementedError



    def build_timeout_ctx(self, ctx: SourceContext | None = None) -> SourceContext:
        """
        Conveniencia: devuelve un ctx usando el timeout propio de la fuente
        si el engine no le pasa uno explícito.
        """
        if ctx is None:
            return SourceContext(timeout_s=self.timeout_s)
        return SourceContext(
            timeout_s=self.timeout_s,
            auth_key=ctx.auth_key,
            user_agent=ctx.user_agent,
            max_observations_len=ctx.max_observations_len,
        )