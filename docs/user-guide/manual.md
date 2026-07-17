# Manual de usuario

## Inicio de sesion

Ingrese con una cuenta demo. El sistema valida credenciales y aplica bloqueo temporal ante intentos
fallidos repetidos. La sesion se renueva mediante una cookie HttpOnly rotativa; al cerrar sesion, el
backend revoca la sesion antes de eliminar el estado local.

Las sesiones activas pueden consultarse en `GET /api/v1/auth/sessions` y revocarse individualmente
mediante `DELETE /api/v1/auth/sessions/{session_id}`. Una sesion revocada invalida inmediatamente los
access tokens vinculados a ella.

## Dashboard

Muestra activos, hallazgos, incidentes, riesgos y recomendaciones calculados desde la base de datos.

## Activos

Permite consultar el inventario, criticidad, responsables y autorizacion de evaluacion. Los activos demo incluyen aplicaciones, servidores, cuentas privilegiadas y dispositivos.

## Riesgos

Cada riesgo usa probabilidad e impacto de 1 a 5. El backend calcula riesgo inherente, residual y clasificacion.

## Hallazgos

Los hallazgos registran severidad, puntaje, responsable, recomendacion y estado.

## Incidentes

Los usuarios con permiso pueden reportar incidentes y asociarlos a activos.

## Evaluaciones

Las evaluaciones requieren consentimiento y activos autorizados. El MVP verifica encabezados HTTP de forma pasiva y bloquea destinos peligrosos.

## Reportes

El reporte de inventario se descarga en CSV desde `/api/v1/reports/assets.csv`.

## Concientizacion

Los modulos educativos demo cubren phishing, contrasenas, proteccion de datos y reporte oportuno.

## Administracion

Administradores consultan usuarios, auditoria y gestionan la configuracion base del sistema.
