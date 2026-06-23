# Install Upgrade Rollback

## Skripte

- `scripts/install_release.py`
- `scripts/upgrade_release.py`
- `scripts/rollback_release.py`

## Prinzip

- Installation aus einem sauberen Bundle-Verzeichnis
- frisches `.venv`, nie mitgeliefert
- optionale Dependency-Installation aus `requirements.txt`
- Release-State in `.doktrin_release_state.json`
- Dry-Run fuer Install und Rollback

## Reihenfolge

1. `install_doctor.py` oder `GET /api/install/doctor`
2. `verify_release.py`
3. `install_release.py` oder `upgrade_release.py`
4. Health-/Smoke-Pruefung
5. bei Bedarf `rollback_release.py`
