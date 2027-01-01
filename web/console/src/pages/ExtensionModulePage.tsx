import { useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import { Box, Button, Group, Loader, Paper, Stack, Text, Title } from '@mantine/core';
import { ExternalLink } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '../api';
import type { ConsoleModuleNav } from '../types';

export function ExtensionModulePage() {
  const { t } = useTranslation();
  const { moduleId } = useParams<{ moduleId: string }>();
  const [loading, setLoading] = useState(true);
  const [entry, setEntry] = useState<ConsoleModuleNav | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .listConsoleModules()
      .then((mods) => {
        if (!active) return;
        const found = mods.find((m) => m.id === moduleId || m.module === moduleId) ?? null;
        setEntry(found);
      })
      .catch(() => {
        if (active) setEntry(null);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [moduleId]);

  if (loading) {
    return (
      <Group justify="center" py="xl">
        <Loader size="sm" />
      </Group>
    );
  }

  if (!entry) {
    return (
      <Paper withBorder p="xl" radius="sm" ta="center" style={{ borderColor: '#e2e8f0' }}>
        <Text size="sm" c="#64748b">
          {t('extensions.notFound')}
        </Text>
      </Paper>
    );
  }

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center">
        <Title order={3} c="#0f172a">
          {entry.label}
        </Title>
        <Button
          component="a"
          href={entry.path}
          target="_blank"
          rel="noopener noreferrer"
          variant="default"
          size="xs"
          rightSection={<ExternalLink size={12} />}
        >
          {t('extensions.openDirect')}
        </Button>
      </Group>

      <Box
        style={{
          border: '1px solid #e2e8f0',
          borderRadius: 6,
          overflow: 'hidden',
          height: 'calc(100vh - 150px)',
          minHeight: 520,
          backgroundColor: '#ffffff',
        }}
      >
        <iframe
          title={entry.label}
          src={entry.path}
          style={{ width: '100%', height: '100%', border: 0 }}
        />
      </Box>
    </Stack>
  );
}
