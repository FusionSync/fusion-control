import { useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Alert,
  Box,
  Button,
  Center,
  Code,
  Group,
  Paper,
  Stack,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { AlertCircle, CheckCircle2, ShieldCheck, XCircle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '../api';
import { useAuth } from '../auth';
import { LanguageToggle } from '../components/LanguageToggle';
import { getErrorMessage } from '../utils/format';

export function AuthorizeDevicePage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { user } = useAuth();
  const [searchParams] = useSearchParams();

  const [userCode, setUserCode] = useState((searchParams.get('user_code') ?? '').trim().toUpperCase());
  const clientName = (searchParams.get('client_name') ?? '').trim();
  const scope = (searchParams.get('scope') ?? '').trim();
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [decision, setDecision] = useState<'approved' | 'denied' | null>(null);

  const handleDecision = async (approve: boolean) => {
    const trimmed = userCode.trim().toUpperCase();
    if (!trimmed) {
      setError(t('authorize.codeRequired'));
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.approveDeviceAuth({ user_code: trimmed, approve });
      setDecision(res.status === 'approved' ? 'approved' : 'denied');
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  const accountLabel = user?.displayName || user?.username || user?.authSubject || '';

  return (
    <Center mih="100vh" bg="#f8fafc" p="md" pos="relative">
      <Box pos="absolute" top={16} right={16}>
        <LanguageToggle />
      </Box>
      <Box w="100%" maw={440}>
        <Paper withBorder p="xl" radius="md" bg="#ffffff" style={{ borderColor: '#e2e8f0' }}>
          <Stack gap="md">
            <Group gap="xs">
              <ShieldCheck size={22} color="#0f172a" />
              <Title order={3} c="#0f172a">
                {t('authorize.title')}
              </Title>
            </Group>

            <Text size="sm" c="#475569">
              {t('authorize.subtitle', { account: accountLabel })}
            </Text>

            {(clientName || scope) && (
              <Paper withBorder p="xs" radius="sm" bg="#f8fafc" style={{ borderColor: '#e2e8f0' }}>
                <Stack gap={4}>
                  {clientName && (
                    <Group justify="space-between" gap="xs">
                      <Text size="xs" c="#64748b">
                        {t('authorize.clientLabel')}
                      </Text>
                      <Code fz="xs">{clientName}</Code>
                    </Group>
                  )}
                  {scope && (
                    <Group justify="space-between" gap="xs">
                      <Text size="xs" c="#64748b">
                        {t('authorize.scopeLabel')}
                      </Text>
                      <Code fz="xs">{scope}</Code>
                    </Group>
                  )}
                </Stack>
              </Paper>
            )}

            {error && (
              <Alert color="red" variant="light" icon={<AlertCircle size={16} />}>
                {error}
              </Alert>
            )}

            {decision ? (
              <Stack gap="md">
                <Alert
                  color={decision === 'approved' ? 'teal' : 'gray'}
                  variant="light"
                  icon={decision === 'approved' ? <CheckCircle2 size={16} /> : <XCircle size={16} />}
                >
                  {decision === 'approved'
                    ? t('authorize.approvedMessage')
                    : t('authorize.deniedMessage')}
                </Alert>
                <Group justify="space-between">
                  <Code fz="sm">{userCode}</Code>
                  <Button size="xs" variant="light" onClick={() => navigate('/nodes')}>
                    {t('authorize.backToConsole')}
                  </Button>
                </Group>
              </Stack>
            ) : (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleDecision(true);
                }}
              >
                <Stack gap="sm">
                  <TextInput
                    label={t('authorize.codeLabel')}
                    placeholder="ABCD-EFGH"
                    value={userCode}
                    onChange={(e) => setUserCode(e.currentTarget.value.toUpperCase())}
                    styles={{
                      input: {
                        fontFamily: 'monospace',
                        fontSize: 18,
                        letterSpacing: '0.12em',
                        textAlign: 'center',
                      },
                    }}
                  />

                  <Group grow mt="xs">
                    <Button
                      type="button"
                      variant="default"
                      color="gray"
                      disabled={submitting}
                      onClick={() => void handleDecision(false)}
                    >
                      {t('authorize.denyButton')}
                    </Button>
                    <Button type="submit" loading={submitting}>
                      {t('authorize.approveButton')}
                    </Button>
                  </Group>
                </Stack>
              </form>
            )}
          </Stack>
        </Paper>
      </Box>
    </Center>
  );
}
