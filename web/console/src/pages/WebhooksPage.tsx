import { useCallback, useEffect, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Box,
  Button,
  Code,
  CopyButton,
  Group,
  Loader,
  Modal,
  MultiSelect,
  PasswordInput,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core';
import { modals } from '@mantine/modals';
import { notifications } from '@mantine/notifications';
import {
  AlertCircle,
  Check,
  Copy,
  History,
  Pencil,
  Plus,
  RefreshCw,
  Send,
  Trash2,
} from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '../api';
import type { WebhookDeliveryView, WebhookSubscriptionView } from '../types';
import { formatDateTime, getErrorMessage } from '../utils/format';

const EVENT_OPTIONS = [
  { value: '*', label: '* (All events)' },
  { value: 'node.registered', label: 'node.registered' },
  { value: 'node.online', label: 'node.online' },
  { value: 'node.offline', label: 'node.offline' },
  { value: 'node.archived', label: 'node.archived' },
  { value: 'policy.changed', label: 'policy.changed' },
  { value: 'connection.opened', label: 'connection.opened' },
  { value: 'connection.closed', label: 'connection.closed' },
];

function deliveryStatusColor(status: string): string {
  switch (status) {
    case 'delivered':
      return 'teal';
    case 'retrying':
    case 'pending':
      return 'yellow';
    case 'dead_letter':
      return 'red';
    default:
      return 'gray';
  }
}

export function WebhooksPage() {
  const { t } = useTranslation();
  const [loading, setLoading] = useState(true);
  const [webhooks, setWebhooks] = useState<WebhookSubscriptionView[]>([]);
  const [generatedSecret, setGeneratedSecret] = useState<string | null>(null);

  // Create / Edit modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<WebhookSubscriptionView | null>(null);
  const [url, setUrl] = useState('');
  const [secret, setSecret] = useState('');
  const [events, setEvents] = useState<string[]>(['*']);
  const [enabled, setEnabled] = useState(true);
  const [description, setDescription] = useState('');
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  // Test & Deliveries modal state
  const [testingId, setTestingId] = useState<string | null>(null);
  const [deliveriesTarget, setDeliveriesTarget] = useState<WebhookSubscriptionView | null>(null);
  const [deliveriesLoading, setDeliveriesLoading] = useState(false);
  const [deliveries, setDeliveries] = useState<WebhookDeliveryView[]>([]);

  const loadWebhooks = useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.listWebhooks();
      setWebhooks(list);
    } catch (err) {
      notifications.show({
        title: t('webhooks.toastLoadFailed'),
        message: getErrorMessage(err),
        color: 'red',
      });
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    void loadWebhooks();
  }, [loadWebhooks]);

  const openCreate = () => {
    setEditing(null);
    setUrl('');
    setSecret('');
    setEvents(['*']);
    setEnabled(true);
    setDescription('');
    setFormError(null);
    setModalOpen(true);
  };

  const openEdit = (sub: WebhookSubscriptionView) => {
    setEditing(sub);
    setUrl(sub.url);
    setSecret('');
    setEvents(sub.events.length > 0 ? sub.events : ['*']);
    setEnabled(sub.enabled);
    setDescription(sub.description);
    setFormError(null);
    setModalOpen(true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!url.trim()) {
      setFormError(t('webhooks.validationUrlRequired'));
      return;
    }

    setSaving(true);
    try {
      const payloadEvents = events.length > 0 ? events : ['*'];
      if (editing) {
        await api.updateWebhook(editing.id, {
          url: url.trim(),
          events: payloadEvents,
          enabled,
          description: description.trim(),
          ...(secret.trim() ? { secret: secret.trim() } : {}),
        });
        notifications.show({
          title: t('webhooks.toastUpdated'),
          message: url.trim(),
          color: 'teal',
        });
      } else {
        const created = await api.createWebhook({
          url: url.trim(),
          events: payloadEvents,
          enabled,
          description: description.trim(),
          ...(secret.trim() ? { secret: secret.trim() } : {}),
        });
        if (created.secret) {
          setGeneratedSecret(created.secret);
        }
        notifications.show({
          title: t('webhooks.toastCreated'),
          message: created.url,
          color: 'teal',
        });
      }
      setModalOpen(false);
      await loadWebhooks();
    } catch (err) {
      setFormError(getErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = async (sub: WebhookSubscriptionView, nextEnabled: boolean) => {
    try {
      const updated = await api.updateWebhook(sub.id, { enabled: nextEnabled });
      setWebhooks((prev) => prev.map((w) => (w.id === updated.id ? updated : w)));
    } catch (err) {
      notifications.show({
        title: t('webhooks.toastUpdateFailed'),
        message: getErrorMessage(err),
        color: 'red',
      });
    }
  };

  const handleTest = async (sub: WebhookSubscriptionView) => {
    setTestingId(sub.id);
    try {
      const res = await api.testWebhook(sub.id);
      const ok = res.status === 'delivered';
      notifications.show({
        title: ok ? t('webhooks.toastTestSuccess') : t('webhooks.toastTestFailed'),
        message: ok
          ? t('webhooks.toastTestSuccessMsg', { status: res.httpStatus ?? 200 })
          : res.error || t('webhooks.toastTestFailed'),
        color: ok ? 'teal' : 'red',
      });
      if (deliveriesTarget && deliveriesTarget.id === sub.id) {
        void loadDeliveries(sub);
      }
    } catch (err) {
      notifications.show({
        title: t('webhooks.toastTestFailed'),
        message: getErrorMessage(err),
        color: 'red',
      });
    } finally {
      setTestingId(null);
    }
  };

  const loadDeliveries = async (sub: WebhookSubscriptionView) => {
    setDeliveriesTarget(sub);
    setDeliveriesLoading(true);
    try {
      const list = await api.listWebhookDeliveries(sub.id, 50);
      setDeliveries(list);
    } catch (err) {
      notifications.show({
        title: t('webhooks.toastDeliveriesFailed'),
        message: getErrorMessage(err),
        color: 'red',
      });
      setDeliveries([]);
    } finally {
      setDeliveriesLoading(false);
    }
  };

  const confirmDelete = (sub: WebhookSubscriptionView) => {
    modals.openConfirmModal({
      title: t('webhooks.deleteConfirmTitle'),
      children: (
        <Text size="sm" c="#334155">
          {t('webhooks.deleteConfirmBody', { url: sub.url })}
        </Text>
      ),
      labels: { confirm: t('common.delete'), cancel: t('common.cancel') },
      confirmProps: { color: 'red' },
      onConfirm: async () => {
        try {
          await api.deleteWebhook(sub.id);
          notifications.show({
            title: t('webhooks.toastDeleted'),
            message: sub.url,
            color: 'teal',
          });
          await loadWebhooks();
        } catch (err) {
          notifications.show({
            title: t('webhooks.toastDeleteFailed'),
            message: getErrorMessage(err),
            color: 'red',
          });
        }
      },
    });
  };

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center">
        <Stack gap={2}>
          <Title order={3} c="#0f172a">
            {t('webhooks.title')}
          </Title>
          <Text size="xs" c="#64748b">
            {t('webhooks.subtitle')}
          </Text>
        </Stack>
        <Group gap="xs">
          <Button
            variant="default"
            leftSection={<RefreshCw size={13} />}
            loading={loading}
            onClick={() => void loadWebhooks()}
          >
            {t('common.refresh')}
          </Button>
          <Button leftSection={<Plus size={13} />} onClick={openCreate}>
            {t('webhooks.addWebhook')}
          </Button>
        </Group>
      </Group>

      {generatedSecret && (
        <Alert
          color="teal"
          variant="light"
          title={t('webhooks.secretOnceTitle')}
          withCloseButton
          onClose={() => setGeneratedSecret(null)}
        >
          <Stack gap="xs">
            <Text size="xs">{t('webhooks.secretOnceHint')}</Text>
            <Group gap="xs">
              <Code fz="xs">{generatedSecret}</Code>
              <CopyButton value={generatedSecret}>
                {({ copied, copy }) => (
                  <Button
                    size="xs"
                    variant="default"
                    leftSection={copied ? <Check size={12} /> : <Copy size={12} />}
                    onClick={copy}
                  >
                    {copied ? t('common.copied') : t('webhooks.copySecret')}
                  </Button>
                )}
              </CopyButton>
            </Group>
          </Stack>
        </Alert>
      )}

      <Box className="console-table-wrap">
        {loading && webhooks.length === 0 ? (
          <Group justify="center" py="xl">
            <Loader size="sm" />
          </Group>
        ) : webhooks.length === 0 ? (
          <Box py="xl" px="md" ta="center">
            <Text size="sm" c="#64748b">
              {t('webhooks.empty')}
            </Text>
          </Box>
        ) : (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t('webhooks.colUrl')}</Table.Th>
                <Table.Th>{t('webhooks.colEvents')}</Table.Th>
                <Table.Th>{t('webhooks.colDescription')}</Table.Th>
                <Table.Th>{t('webhooks.colSecret')}</Table.Th>
                <Table.Th>{t('common.enabled')}</Table.Th>
                <Table.Th w={140}>{t('common.actions')}</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {webhooks.map((sub) => (
                <Table.Tr key={sub.id}>
                  <Table.Td>
                    <Code fz="xs">{sub.url}</Code>
                  </Table.Td>
                  <Table.Td>
                    <Group gap={4} wrap="wrap">
                      {sub.events.map((ev) => (
                        <Badge key={ev} size="xs" variant="light" color="indigo">
                          {ev}
                        </Badge>
                      ))}
                    </Group>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs" c="#334155">
                      {sub.description || '—'}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Badge size="xs" variant="outline" color={sub.hasSecret ? 'teal' : 'gray'}>
                      {sub.hasSecret ? t('webhooks.secretConfigured') : t('common.none')}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <Switch
                      size="xs"
                      checked={sub.enabled}
                      onChange={(e) => void handleToggle(sub, e.currentTarget.checked)}
                    />
                  </Table.Td>
                  <Table.Td>
                    <Group gap={4} wrap="nowrap">
                      <Tooltip label={t('webhooks.testTooltip')}>
                        <ActionIcon
                          variant="subtle"
                          color="blue"
                          size="sm"
                          loading={testingId === sub.id}
                          onClick={() => void handleTest(sub)}
                        >
                          <Send size={13} />
                        </ActionIcon>
                      </Tooltip>
                      <Tooltip label={t('webhooks.deliveriesTooltip')}>
                        <ActionIcon
                          variant="subtle"
                          color="gray"
                          size="sm"
                          onClick={() => void loadDeliveries(sub)}
                        >
                          <History size={13} />
                        </ActionIcon>
                      </Tooltip>
                      <Tooltip label={t('webhooks.editTooltip')}>
                        <ActionIcon
                          variant="subtle"
                          color="gray"
                          size="sm"
                          onClick={() => openEdit(sub)}
                        >
                          <Pencil size={13} />
                        </ActionIcon>
                      </Tooltip>
                      <Tooltip label={t('webhooks.deleteTooltip')}>
                        <ActionIcon
                          variant="subtle"
                          color="red"
                          size="sm"
                          onClick={() => confirmDelete(sub)}
                        >
                          <Trash2 size={13} />
                        </ActionIcon>
                      </Tooltip>
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Box>

      {/* Create / Edit Subscription Modal */}
      <Modal
        opened={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editing ? t('webhooks.editModalTitle') : t('webhooks.createModalTitle')}
        size="md"
      >
        <form onSubmit={handleSave}>
          <Stack gap="sm">
            {formError && (
              <Alert color="red" variant="light" icon={<AlertCircle size={16} />}>
                {formError}
              </Alert>
            )}

            <TextInput
              label={t('webhooks.fieldUrl')}
              placeholder="https://hooks.example.com/fusion"
              required
              value={url}
              onChange={(e) => setUrl(e.currentTarget.value)}
            />

            <MultiSelect
              label={t('webhooks.fieldEvents')}
              description={t('webhooks.fieldEventsDesc')}
              data={EVENT_OPTIONS}
              value={events}
              onChange={setEvents}
              searchable
            />

            <PasswordInput
              label={t('webhooks.fieldSecret')}
              description={
                editing ? t('webhooks.fieldSecretEditDesc') : t('webhooks.fieldSecretCreateDesc')
              }
              placeholder={t('webhooks.fieldSecretPlaceholder')}
              value={secret}
              onChange={(e) => setSecret(e.currentTarget.value)}
            />

            <TextInput
              label={t('webhooks.fieldDescription')}
              placeholder={t('webhooks.fieldDescriptionPlaceholder')}
              value={description}
              onChange={(e) => setDescription(e.currentTarget.value)}
            />

            <Switch
              label={t('common.enabled')}
              checked={enabled}
              onChange={(e) => setEnabled(e.currentTarget.checked)}
            />

            <Group justify="flex-end" mt="xs">
              <Button variant="default" onClick={() => setModalOpen(false)}>
                {t('common.cancel')}
              </Button>
              <Button type="submit" loading={saving}>
                {editing ? t('common.saveChanges') : t('webhooks.createButton')}
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      {/* Delivery Logs Modal */}
      <Modal
        opened={Boolean(deliveriesTarget)}
        onClose={() => setDeliveriesTarget(null)}
        title={
          deliveriesTarget
            ? t('webhooks.deliveriesModalTitle', { url: deliveriesTarget.url })
            : ''
        }
        size="xl"
      >
        <Stack gap="sm">
          <Group justify="space-between">
            <Text size="xs" c="#64748b">
              {t('webhooks.deliveriesCount', { count: deliveries.length })}
            </Text>
            {deliveriesTarget && (
              <Group gap="xs">
                <Button
                  size="xs"
                  variant="default"
                  leftSection={<RefreshCw size={12} />}
                  loading={deliveriesLoading}
                  onClick={() => void loadDeliveries(deliveriesTarget)}
                >
                  {t('common.refresh')}
                </Button>
                <Button
                  size="xs"
                  leftSection={<Send size={12} />}
                  loading={testingId === deliveriesTarget.id}
                  onClick={() => void handleTest(deliveriesTarget)}
                >
                  {t('webhooks.sendTest')}
                </Button>
              </Group>
            )}
          </Group>

          {deliveriesLoading && deliveries.length === 0 ? (
            <Group justify="center" py="lg">
              <Loader size="sm" />
            </Group>
          ) : deliveries.length === 0 ? (
            <Text size="sm" c="#64748b" ta="center" py="lg">
              {t('webhooks.deliveriesEmpty')}
            </Text>
          ) : (
            <Table>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>{t('webhooks.colEventType')}</Table.Th>
                  <Table.Th>{t('common.status')}</Table.Th>
                  <Table.Th>{t('webhooks.colAttempt')}</Table.Th>
                  <Table.Th>{t('webhooks.colHttpStatus')}</Table.Th>
                  <Table.Th>{t('webhooks.colError')}</Table.Th>
                  <Table.Th>{t('common.created')}</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {deliveries.map((d) => (
                  <Table.Tr key={d.id}>
                    <Table.Td>
                      <Code fz="xs">{d.eventType}</Code>
                    </Table.Td>
                    <Table.Td>
                      <Badge size="xs" variant="light" color={deliveryStatusColor(d.status)}>
                        {d.status}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{d.attempt}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{d.httpStatus ?? '—'}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" c={d.error ? 'red' : '#64748b'} lineClamp={2}>
                        {d.error || '—'}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" c="#64748b">
                        {formatDateTime(d.createdAt)}
                      </Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )}
        </Stack>
      </Modal>
    </Stack>
  );
}
