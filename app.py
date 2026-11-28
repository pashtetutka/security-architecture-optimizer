"""Редактор опросников, подбор SIEM и справочник ETL."""
from pathlib import Path

import streamlit as st

from siem.decision.ui import catalog_page, organizations_page


st.set_page_config(page_title='SIEM Decision Support', layout='wide')
st.title('Подбор SIEM для организации')
root = Path(__file__).resolve().parent
analysis, catalog = st.tabs(['Анализ организации', 'Справочник ETL'])
with analysis:
    organizations_page(root)
with catalog:
    catalog_page(root)
