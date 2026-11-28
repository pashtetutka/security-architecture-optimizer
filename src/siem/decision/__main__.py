"""Validate questionnaires or rank SIEM using a local ETL catalog."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .scenarios import summarize_scenario
from .questionnaire import load_questionnaire


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Проверка готовых опросных листов организаций')
    parser.add_argument('paths', nargs='+', help='JSON-файл сценария или каталог сценариев')
    parser.add_argument('--catalog', type=Path, help='Каталог ETL v2 для ранжирования')
    parser.add_argument('--requirements', type=Path, help='JSON требований организации')
    parser.add_argument('--workbook', type=Path, help='Справочная книга SIEManal.xlsx')
    args = parser.parse_args(argv)
    files = []
    for raw_path in args.paths:
        path = Path(raw_path)
        files.extend(sorted(path.glob('*.json')) if path.is_dir() else [path])
    if args.catalog:
        from siem.domain.identity import load_default_dictionary
        from siem.etl.bundle import load_bundle

        from .contract_assessment import MODEL_POLICY_VERSION, project_legacy_coverage
        from .ranking import rank_siems
        from .workbook import read_workbook

        if len(files) != 1:
            parser.error('Для ранжирования укажите один опросник')
        bundle = load_bundle(args.catalog)
        if bundle['status'] == 'no_data':
            parser.error('Каталог ETL не содержит извлечённых данных')
        scenario, saved = load_questionnaire(files[0].read_bytes())
        if not args.requirements and 'requirements' not in saved:
            parser.error('Укажите --requirements или загрузите сохранённую анкету с параметрами оценки')
        requirements = (json.loads(args.requirements.read_text(encoding='utf-8-sig')) if args.requirements
                        else saved['requirements'])
        if isinstance(requirements, dict) and scenario['scenario_id'] in requirements:
            requirements = requirements[scenario['scenario_id']]
        elif isinstance(requirements, dict) and requirements and all(isinstance(v, dict) for v in requirements.values()) and 'quotes_mrub' not in requirements and 'weight_profile' not in requirements:
            parser.error('В справочнике требований отсутствует выбранная организация')
        workbook = read_workbook(args.workbook) if args.workbook else None
        projection = project_legacy_coverage(scenario, bundle, load_default_dictionary(), MODEL_POLICY_VERSION)
        reports = rank_siems(scenario, projection, bundle, requirements, workbook,
                             None if args.requirements else saved.get('weights'))
    else:
        if args.requirements or args.workbook:
            parser.error('--requirements и --workbook используются с --catalog')
        reports = [summarize_scenario(load_questionnaire(path.read_bytes())[0]) for path in files]
    print(json.dumps(reports, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
