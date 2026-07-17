# Changelog

## Unreleased

### Added

- Refresh tokens opacos almacenados como hash SHA-256.
- Rotacion de refresh tokens con deteccion de reutilizacion y revocacion familiar.
- Listado y revocacion individual de sesiones activas.
- Renovacion automatica de access tokens desde el cliente web.
- Pruebas de replay, revocacion inmediata y aislamiento entre organizaciones.

### Changed

- Los access JWT ahora estan vinculados a una sesion activa mediante `sid`.
- El cierre de sesion revoca primero la sesion persistida y luego limpia el cliente.
- Los intentos de autenticacion desconocidos ejecutan Argon2 para reducir senales de enumeracion.
