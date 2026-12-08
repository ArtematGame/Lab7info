import unittest
from archlab.request_input import build, extract
from archlab.validation import validate_project, errors_only
from archlab import questionnaire as Q, service as S

class RequestTests(unittest.TestCase):
    def test_shop(self):
        p = build('Shop', 'Публичный сайт на IaaS. Покупатели. Нужна база данных. Персональные данные. Удалённое администрирование через VPN и bastion. MFA: да. Копии: да. RTO 4 часа.')
        a = Q.effective_answers(p)
        self.assertEqual(a['admin_method'], 'vpn_bastion')
        self.assertEqual(a['rto_hours'], 4)
        self.assertTrue(p['versions']['proposed']['nodes'])
        self.assertIsNone(p['versions']['final'])
        self.assertFalse(errors_only(validate_project(p)))
        self.assertNotEqual(S.status(p)[0], S.STATUS_OK)
    def test_negative(self):
        a = extract('Без доступа из интернета. Без базы данных. Без загрузки файлов. Без MFA.')
        for k in ('public_web','has_db','file_upload','admin_mfa'):
            self.assertIs(a[k], False)
    def test_conflict(self):
        a = extract('Нужна база данных. Без базы данных. IaaS или SaaS.')
        self.assertNotIn('has_db', a)
        self.assertNotIn('placement', a)
    def test_incomplete(self):
        p = build('Test','Внутренний проект')
        self.assertEqual(set(p['answers']), {'purpose'})
        self.assertNotEqual(S.status(p)[0], S.STATUS_OK)
    def test_empty(self):
        with self.assertRaises(ValueError):
            build('Test','  ')
