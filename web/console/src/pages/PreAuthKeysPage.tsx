import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Code,
  CopyButton,
  Group,
  Modal,
  NumberInput,
  Paper,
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
import { AlertCircle, Check, Copy, KeyRound, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '../api';
import { useAuth } from '../auth';
import type { PreAuthKeyView, UserView } from '../types';
import { formatDateTime, getErrorMessage, shortId } from '../utils/format';

export function PreAuthKeysPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const isAdmin = user?.platformRole === 'admin';
  const [keys, setKeys] = useState<PreAuthKeyView[]>([]);
  const [users, setUsers] = useState<UserView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [label, setLabel] = useState('');
  const [reusable, setReusable] = useState(false);
  const [expiresHours, setExpiresHours] = useState<number | string>(24);
  const [creating, setCreating] = useState(false);

  const [createdSecret, setCreatedSecret] = useState<PreAuthKeyView | null>(null);

  const loadKeys = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [list, usersList] = await Promise.all([
        api.listPreAuthKeys(),
        isAdmin ? api.listUsers() : Promise.resolve([]),
      ]);
      setKeys(list);
      setUsers(usersList);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  const userMap = useMemo(() => {
    const map = new Map<string, UserView>();
    for (const u of users) map.set(u.id, u);
    return map;
  }, [users]);

  const formatOwner = useCallback(
    (userId: string) => {
      if (user && userId === user.id) {
        return user.displayName || user.username || t('common.you');
      }
      const found = userMap.get(userId);
      if (found) {
        return found.displayName || found.username || found.authSubject;
      }
      return shortId(userId);
    },
    [user, userMap, t],
  );

  useEffect(() => {
    void loadKeys();
  }, [loadKeys]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      const hours = typeof expiresHours === 'number' && expiresHours > 0 ? expiresHours : 0;
      const created = await api.createPreAuthKey({
        label: label.trim() || undefined,
        reusable,
        expires_in_seconds: hours > 0 ? Math.floor(hours * 3600) : undefined,
      });
      setCreateOpen(false);
      setLabel('');
      setReusable(false);
      setExpiresHours(24);
      setCreatedSecret(created);
      await loadKeys();
    } catch (err) {
      notifications.show({
        title: t('preauthKeys.toastCreateFailed'),
        message: getErrorMessage(err),
        color: 'red',
      });
    } finally {
      setCreating(false);
    }
  };

  const confirmRevoke = (item: PreAuthKeyView) => {
    modals.openConfirmModal({
      title: t('preauthKeys.revokeConfirmTitle'),
      children: (
        <Text size="sm" c="#334155">
          {t('preauthKeys.revokeConfirmBody', {
            label: item.label || item.prefix,
            prefix: item.prefix,
          })}
        </Text>
      ),
      labels: { confirm: t('preauthKeys.revokeConfirmButton'), cancel: t('common.cancel') },
      confirmProps: { color: 'red' },
      onConfirm: async () => {
        try {
          await api.revokePreAuthKey(item.id);
          notifications.show({
            title: t('preauthKeys.toastRevoked'),
            message: t('preauthKeys.toastRevokedMsg', { prefix: item.prefix }),
            color: 'teal',
          });
          await loadKeys();
        } catch (err) {
          notifications.show({
            title: t('preauthKeys.toastRevokeFailed'),
            message: getErrorMessage(err),
            color: 'red',
          });
        }
      },
    });
  };

  const renderStatus = (item: PreAuthKeyView) => {
    if (!item.reusable && item.used_count > 0) {
      return (
        <Badge size="xs" color="blue" variant="light">
          {t('preauthKeys.statusUsed')}
        </Badge>
      );
    }
    if (item.revoked_at) {
      return (
        <Badge size="xs" color="gray" variant="light">
          {t('preauthKeys.statusRevoked')}
        </Badge>
      );
    }
    if (item.expires_at && new Date(item.expires_at).getTime() <= Date.now()) {
      return (
        <Badge size="xs" color="orange" variant="light">
          {t('preauthKeys.statusExpired')}
        </Badge>
      );
    }
    return (
      <Badge size="xs" color="teal" variant="light">
        {t('preauthKeys.statusActive')}
      </Badge>
    );
  };

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center">
        <div>
          <Title order={3} c="#0f172a">
            {t('preauthKeys.title')}
          </Title>
          <Text size="xs" c="#64748b" mt={2}>
            {t('preauthKeys.subtitle')}
          </Text>
        </div>
        <Group gap="xs">
          <Button
            size="xs"
            variant="default"
            leftSection={<RefreshCw size={14} />}
            loading={loading}
            onClick={() => void loadKeys()}
          >
            {t('common.refresh')}
          </Button>
          <Button size="xs" leftSection={<Plus size={14} />} onClick={() => setCreateOpen(true)}>
            {t('preauthKeys.createButton')}
          </Button>
        </Group>
      </Group>

      {error && (
        <Alert color="red" variant="light" icon={<AlertCircle size={16} />}>
          {error}
        </Alert>
      )}

      {createdSecret?.key && (
        <Alert
          color="teal"
          variant="light"
          icon={<KeyRound size={16} />}
          withCloseButton
          onClose={() => setCreatedSecret(null)}
          title={t('preauthKeys.secretOnceTitle')}
        >
          <Stack gap="xs">
            <Text size="xs">{t('preauthKeys.secretOnceHint')}</Text>
            <Group gap="xs">
              <Code fz="xs" style={{ wordBreak: 'break-all' }}>
                {createdSecret.key}
              </Code>
              <CopyButton value={createdSecret.key}>
                {({ copied, copy }) => (
                  <Button
                    size="xs"
                    variant="light"
                    leftSection={copied ? <Check size={14} /> : <Copy size={14} />}
                    onClick={copy}
                  >
                    {copied ? t('common.copied') : t('preauthKeys.copyKey')}
                  </Button>
                )}
              </CopyButton>
            </Group>
          </Stack>
        </Alert>
      )}

      <Paper withBorder radius="sm" style={{ borderColor: '#e2e8f0', overflow: 'hidden' }}>
        <Table verticalSpacing="xs" horizontalSpacing="sm" highlightOnHover>
          <Table.Thead bg="#f8fafc">
            <Table.Tr>
              <Table.Th>{t('preauthKeys.colLabel')}</Table.Th>
              {isAdmin && <Table.Th>{t('preauthKeys.colOwner')}</Table.Th>}
              <Table.Th>{t('preauthKeys.colPrefix')}</Table.Th>
              <Table.Th>{t('preauthKeys.colMode')}</Table.Th>
              <Table.Th>{t('preauthKeys.colUsed')}</Table.Th>
              <Table.Th>{t('common.status')}</Table.Th>
              <Table.Th>{t('preauthKeys.colExpires')}</Table.Th>
              <Table.Th>{t('common.created')}</Table.Th>
              <Table.Th ta="right">{t('common.actions')}</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {keys.length === 0 ? (
              <Table.Tr>
                <Table.Td colSpan={isAdmin ? 9 : 8}>
                  <Text size="xs" c="#64748b" ta="center" py="md">
                    {t('preauthKeys.empty')}
                  </Text>
                </Table.Td>
              </Table.Tr>
            ) : (
              keys.map((item) => (
                <Table.Tr key={item.id}>
                  <Table.Td>
                    <Text size="xs" fw={500} c="#0f172a">
                      {item.label || t('common.none')}
                    </Text>
                  </Table.Td>
                  {isAdmin && (
                    <Table.Td>
                      <Text size="xs" c="#334155">
                        {formatOwner(item.user_id)}
                      </Text>
                    </Table.Td>
                  )}
                  <Table.Td>
                    <Code fz="xs">{item.prefix}...</Code>
                  </Table.Td>
                  <Table.Td>
                    <Badge size="xs" variant="outline" color={item.reusable ? 'blue' : 'gray'}>
                      {item.reusable ? t('preauthKeys.modeReusable') : t('preauthKeys.modeOneShot')}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs">{item.used_count}</Text>
                  </Table.Td>
                  <Table.Td>{renderStatus(item)}</Table.Td>
                  <Table.Td>
                    <Text size="xs" c="#475569">
                      {item.expires_at ? formatDateTime(item.expires_at) : t('common.never')}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs" c="#475569">
                      {formatDateTime(item.created_at)}
                    </Text>
                  </Table.Td>
                  <Table.Td ta="right">
                    {!item.revoked_at && (
                      <Tooltip label={t('preauthKeys.revokeTooltip')}>
                        <ActionIcon
                          size="sm"
                          variant="subtle"
                          color="red"
                          onClick={() => confirmRevoke(item)}
                        >
                          <Trash2 size={14} />
                        </ActionIcon>
                      </Tooltip>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))
            )}
          </Table.Tbody>
        </Table>
      </Paper>

      <Modal
        opened={createOpen}
        onClose={() => setCreateOpen(false)}
        title={t('preauthKeys.modalTitle')}
        size="sm"
      >
        <form onSubmit={handleCreate}>
          <Stack gap="sm">
            <TextInput
              label={t('preauthKeys.fieldLabel')}
              placeholder={t('preauthKeys.fieldLabelPlaceholder')}
              value={label}
              onChange={(e) => setLabel(e.currentTarget.value)}
            />
            <Switch
              label={t('preauthKeys.fieldReusable')}
              description={t('preauthKeys.fieldReusableDesc')}
              checked={reusable}
              onChange={(e) => setReusable(e.currentTarget.checked)}
            />
            <NumberInput
              label={t('preauthKeys.fieldExpiresHours')}
              description={t('preauthKeys.fieldExpiresHoursDesc')}
              min={0}
              max={8760}
              value={expiresHours}
              onChange={setExpiresHours}
            />
            <Group justify="flex-end" mt="xs">
              <Button variant="default" size="xs" onClick={() => setCreateOpen(false)}>
                {t('common.cancel')}
              </Button>
              <Button type="submit" size="xs" loading={creating}>
                {t('preauthKeys.createSubmit')}
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  );
}
