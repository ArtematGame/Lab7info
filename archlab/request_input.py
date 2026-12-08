"""Local, deterministic extraction of explicitly stated requirements from a request."""
import re
from archlab import questionnaire as Q, service as S

# Recognize complete phrases, not isolated mentions of technologies.
BOOL = {
    'public_web': (r'публичный (?:сайт|веб-вход)|доступ из интернета|доступен из интернета', r'без доступа из интернета|нет доступа из интернета|без публичного веб-входа'),
    'has_db': (r'нужна база данных|есть база данных|используется база данных|бд: да', r'без базы данных|бд: нет|база данных не нужна'),
    'admin_remote': (r'удалённое администрирование|удаленное администрирование|администрирование через vpn', r'без удал[её]нного администрирования|только локальное администрирование'),
    'admin_mfa': (r'mfa: да|mfa включена|mfa обязательно', r'mfa: нет|без mfa'),
    'payment': (r'приём платежей|прием платежей|онлайн-оплата|платежи: да', r'без платежей|без оплаты|платежи: нет'),
    'file_upload': (r'загрузка файлов|загрузка видео|файлы: да', r'без загрузки файлов|без загрузки видео|файлы: нет'),
    'backup': (r'резервные копии нужны|резервное копирование требуется|копии: да', r'без резервных копий|копии: нет'),
    'central_logging': (r'централизованное журналирование|siem: да', r'без централизованного журналирования|siem: нет'),
    'availability_critical': (r'критичная доступность|доступность критична', r'доступность не критична'),
}

def extract(text):
    if not isinstance(text, str) or not text.strip() or len(text) > 4000:
        raise ValueError('Введите описание проекта от 1 до 4000 символов')
    t = text.lower().replace('ё', 'е')
    found = {'purpose': text.strip()}
    for key, (yes, no) in BOOL.items():
        neg = re.search(no, t)
        cleaned = re.sub(no, '', t)
        pos = re.search(yes, cleaned)
        if bool(pos) != bool(neg):
            found[key] = bool(pos)
    # Explicit placement, avoiding ambiguous mentions of multiple options.
    placements = [v for v, pat in [('iaas',r'\biaas\b'),('paas',r'\bpaas\b'),('saas',r'\bsaas\b'),('onprem',r'собственн\w* инфраструктур\w*')] if re.search(pat,t)]
    if len(placements) == 1 and not re.search(r'\b(?:не|без)\s+(?:iaas|paas|saas)',t): found['placement'] = placements[0]
    for key, patterns in [('users', [('customers',r'покупател\w*|клиент\w*'),('patients',r'пациент\w*'),('employees',r'сотрудник\w*'),('admins',r'администратор\w*'),('contractors',r'подрядчик\w*')]), ('data_categories',[('pd',r'персональн\w* данн\w*'),('medical',r'медицинск\w* данн\w*'),('public',r'публичн\w* контент'),('payment',r'платежн\w* токен\w*')])]:
        vals = [v for v,pat in patterns if re.search(pat,t) and not re.search(r'(?:без|нет|не обрабатываем)\s+'+pat,t)]
        if vals: found[key] = vals
    if re.search(r'через vpn\s*(?:и|затем|\+)\s*bastion',t): found['admin_method']='vpn_bastion'
    elif re.search(r'администрирование через vpn',t): found['admin_method']='vpn'
    for key in ('rpo','rto'):
        m=re.search(r'\b'+key+r'\s*[:=]?\s*(\d+(?:[.,]\d+)?)\s*(?:ч\b|час\w*)',t)
        if m: found[key+'_hours']=float(m.group(1).replace(',','.'))
    return found


def build(name, text):
    p = S.create(name or 'Архитектура по запросу')
    found = extract(text)
    p['purpose'] = found['purpose']
    applied = []
    for q in Q.load_questions():
        key=q['id']
        if key in found and Q.visibility(p).get(key):
            Q.answer(p,key,found[key],reason='из текстового запроса; требуется подтверждение пользователем')
            applied.append(key)
    p['meta']['request_input'] = {'text': text, 'recognized': applied}
    S.generate(p)
    return p
