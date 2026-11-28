"""Opt-in spreadsheet criteria with stable IDs and conservative scoring."""
from .metric_values import interpret_metric


# Count scales apply only to uncomplicated values in the relevant worksheet row.
COUNT_TARGETS = {'xlsx_262': 50, 'xlsx_263': 50}
DEFAULT_EXTRA_WEIGHTS = dict.fromkeys(
    ('xlsx_32', 'xlsx_40', 'xlsx_49', 'xlsx_58', 'xlsx_59', 'xlsx_70',
     'xlsx_74', 'xlsx_90', 'xlsx_94', 'xlsx_96', 'xlsx_206', 'xlsx_215'), 1)
CORE_OR_CONSTRAINT_ROWS = {
    'xlsx_8', 'xlsx_12', 'xlsx_16', 'xlsx_22', 'xlsx_23', 'xlsx_46', 'xlsx_47',
    'xlsx_82', 'xlsx_190', 'xlsx_195',
}


def workbook_criteria(workbook, *, typed=False):
    definitions = {}
    for key, row in workbook.get('matrix', {}).items():
        if key in CORE_OR_CONSTRAINT_ROWS or key.startswith('unregistered_'):
            continue
        if key in COUNT_TARGETS:
            definitions[key] = {'label': row['label'], 'group': row['group'],
                                'formula': f'Число партнёров / {COUNT_TARGETS[key]}, максимум 1',
                                'target': COUNT_TARGETS[key]}
        elif typed:
            cells = (interpret_metric(key, row['label'], cell['raw']) for cell in row['values'].values())
            if any(c['type'] == 'boolean' and c['state'] == 'known' for c in cells):
                definitions[key] = {'label': row['label'], 'group': row['group'],
                                    'formula': '1 — подтверждено, 0 — явно отсутствует. Условия уточняются отдельно.'}
        elif sum(binary_value(cell) is not None for cell in row['values'].values()) >= 2:
            definitions[key] = {'label': row['label'], 'group': row['group'],
                                'formula': '1 — явное «да», 0 — явное «нет»'}
    return definitions


def binary_value(record):
    return {'да': 1, 'нет': 0}.get((record or {}).get('raw', '').strip().casefold())
