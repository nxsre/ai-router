/*
Copyright (C) 2025 QuantumNous
Global outbound URL whitelist: domains and IP/CIDR; enforced by server on all server-side fetches.
*/

import React, { useCallback, useEffect, useState } from 'react';
import {
  Card,
  Spin,
  Form,
  Switch,
  TextArea,
  Button,
  Typography,
} from '@douyinfe/semi-ui';
import { Link2, AlertTriangle } from 'lucide-react';
import { API, showError, showSuccess, toBoolean } from '../../helpers';
import { useTranslation } from 'react-i18next';

const defaultHint =
  '开启后，所有需要服务端代发的 URL（如 Webhook、拉取资源、SSRF 防护命中的地址等）必须匹配以下域名或 IP/CIDR 之一。支持通配域名：*.example.com。IP 可写 192.168.1.0/24 或单 IP。';

const OutboundUrlWhitelistSetting = () => {
  const { t } = useTranslation();
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [enabled, setEnabled] = useState(false);
  const [domainsText, setDomainsText] = useState('');
  const [ipsText, setIpsText] = useState('');

  const textToLines = (s) =>
    s
      .split(/\r?\n/)
      .map((x) => x.trim())
      .filter((x) => x.length > 0);
  const linesToText = (arr) => (Array.isArray(arr) ? arr.join('\n') : '');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await API.get('/api/option/');
      const { success, message, data } = res.data;
      if (!success) {
        showError(message);
        return;
      }
      let dEnabled = false;
      let dDomains = [];
      let dIps = [];
      for (const item of data) {
        if (item.key === 'outbound_url_whitelist.enabled') {
          dEnabled = toBoolean(item.value);
        } else if (item.key === 'outbound_url_whitelist.domains') {
          try {
            dDomains = item.value ? JSON.parse(item.value) : [];
            if (!Array.isArray(dDomains)) dDomains = [];
          } catch (e) {
            dDomains = [];
          }
        } else if (item.key === 'outbound_url_whitelist.ips') {
          try {
            dIps = item.value ? JSON.parse(item.value) : [];
            if (!Array.isArray(dIps)) dIps = [];
          } catch (e) {
            dIps = [];
          }
        }
      }
      setEnabled(dEnabled);
      setDomainsText(linesToText(dDomains));
      setIpsText(linesToText(dIps));
    } catch (e) {
      showError('加载配置失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const onSave = async () => {
    const domains = textToLines(domainsText);
    const ips = textToLines(ipsText);
    if (enabled && domains.length === 0 && ips.length === 0) {
      showError(
        t(
          '已开启白名单时至少填写一个域名或 IP 段，否则所有出站 URL 将失败',
        ) ||
          '已开启白名单时至少填写一个域名或 IP 段，否则所有出站 URL 将失败',
      );
      return;
    }
    setSaving(true);
    try {
      await API.put('/api/option/', {
        key: 'outbound_url_whitelist.enabled',
        value: String(enabled),
      });
      await API.put('/api/option/', {
        key: 'outbound_url_whitelist.domains',
        value: JSON.stringify(domains),
      });
      await API.put('/api/option/', {
        key: 'outbound_url_whitelist.ips',
        value: JSON.stringify(ips),
      });
      showSuccess(t('保存成功') || '保存成功');
      await load();
    } catch (e) {
      showError('保存失败');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div>
      <Spin spinning={loading}>
        <Card
          title={
            <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Link2 size={18} />
              {t('全局出站 URL 白名单') || '全局出站 URL 白名单'}
            </span>
          }
          style={{ marginTop: 10 }}
        >
          <Form layout='vertical'>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                marginBottom: 12,
              }}
            >
              <AlertTriangle
                size={16}
                style={{ color: 'var(--semi-color-warning)' }}
              />
              <Typography.Text type='tertiary' size='small'>
                {t(defaultHint) || defaultHint}
              </Typography.Text>
            </div>
            <Form.Slot label={t('启用白名单') || '启用白名单'}>
              <Switch
                checked={enabled}
                onChange={setEnabled}
                checkedText='ON'
                uncheckedText='OFF'
              />
            </Form.Slot>
            <Form.Slot
              label={
                (t('域名白名单（每行一个，支持') || '域名白名单（每行一个，支持') +
                ' *.example.com）'
              }
            >
              <TextArea
                value={domainsText}
                onChange={setDomainsText}
                rows={6}
                placeholder='api.openai.com&#10;*.github.io'
                disabled={!enabled}
              />
            </Form.Slot>
            <Form.Slot
              label={t('IP / CIDR 白名单（每行一个）') || 'IP / CIDR 白名单（每行一个）'}
            >
              <TextArea
                value={ipsText}
                onChange={setIpsText}
                rows={5}
                placeholder='203.0.113.0/24&#10;2001:db8::/32'
                disabled={!enabled}
              />
            </Form.Slot>
            <Button type='primary' onClick={onSave} loading={saving}>
              {t('保存') || '保存'}
            </Button>
          </Form>
        </Card>
      </Spin>
    </div>
  );
};

export default OutboundUrlWhitelistSetting;
