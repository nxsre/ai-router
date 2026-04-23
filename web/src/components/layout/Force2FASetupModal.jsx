/*
Copyright (C) 2025 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/

/**
 * 全员强制 2FA：单窗口完成配置（与 personal/TwoFASetting 分离，便于合并上游）
 */

import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Modal,
  Banner,
  Button,
  Divider,
  Typography,
  Steps,
  Input,
  Card,
  Spin,
} from '@douyinfe/semi-ui';
import { IconShield, IconCopy, IconKey } from '@douyinfe/semi-icons';
import { useTranslation } from 'react-i18next';
import { QRCodeSVG } from 'qrcode.react';
import {
  API,
  showError,
  showSuccess,
  showWarning,
  showInfo,
  prepareCredentialCreationOptions,
  buildRegistrationResult,
  isPasskeySupported,
} from '../../helpers';

const { Text, Paragraph } = Typography;

const maskStyle = {
  backgroundColor: 'rgba(55, 65, 81, 0.65)',
};

function BackupCodesBlock({ codes, title, onCopy, t }) {
  return (
    <Card className='!rounded-xl' style={{ width: '100%' }}>
      <div className='space-y-3'>
        <div className='flex items-center justify-between'>
          <Text strong className='text-slate-700 dark:text-slate-200'>
            {title}
          </Text>
        </div>
        <div className='grid grid-cols-1 sm:grid-cols-2 gap-2'>
          {codes.map((code, index) => (
            <div key={index} className='rounded-lg p-3'>
              <div className='flex items-center justify-between'>
                <Text
                  code
                  className='text-sm font-mono text-slate-700 dark:text-slate-200'
                >
                  {code}
                </Text>
                <Text type='quaternary' className='text-xs'>
                  #{(index + 1).toString().padStart(2, '0')}
                </Text>
              </div>
            </div>
          ))}
        </div>
        <Divider margin={12} />
        <Button
          type='primary'
          theme='solid'
          icon={<IconCopy />}
          onClick={onCopy}
          className='!rounded-lg !bg-slate-600 hover:!bg-slate-700 w-full'
        >
          {t('复制所有代码')}
        </Button>
      </div>
    </Card>
  );
}

export default function Force2FASetupModal({ visible, onCompleted }) {
  const { t } = useTranslation();
  const [initLoading, setInitLoading] = useState(false);
  const [loading, setLoading] = useState(false);
  const [setupData, setSetupData] = useState(null);
  const [currentStep, setCurrentStep] = useState(0);
  const [verificationCode, setVerificationCode] = useState('');
  const [passkeyLoading, setPasskeyLoading] = useState(false);
  const [passkeyOk, setPasskeyOk] = useState(false);
  const initialLoadRef = useRef(false);

  const copyTextToClipboard = useCallback(
    (text, successMessage) => {
      navigator.clipboard
        .writeText(text)
        .then(() => showSuccess(successMessage))
        .catch(() => showError(t('复制失败，请手动复制')));
    },
    [t],
  );

  const loadSetup = useCallback(async () => {
    setInitLoading(true);
    try {
      const res = await API.post('/api/user/2fa/setup');
      if (res.data.success) {
        setSetupData(res.data.data);
        setCurrentStep(0);
      } else {
        setSetupData(null);
        showError(res.data.message);
      }
    } catch {
      setSetupData(null);
      showError(t('设置2FA失败'));
    } finally {
      setInitLoading(false);
    }
  }, [t]);

  useEffect(() => {
    isPasskeySupported()
      .then(setPasskeyOk)
      .catch(() => setPasskeyOk(false));
  }, []);

  useEffect(() => {
    if (!visible) {
      initialLoadRef.current = false;
      setSetupData(null);
      setCurrentStep(0);
      setVerificationCode('');
      setInitLoading(false);
      return;
    }
    if (initialLoadRef.current) return;
    initialLoadRef.current = true;
    loadSetup();
  }, [visible, loadSetup]);

  const handleEnable2FA = async () => {
    if (!verificationCode) {
      showWarning(t('请输入验证码'));
      return;
    }
    setLoading(true);
    try {
      const res = await API.post('/api/user/2fa/enable', {
        code: verificationCode,
      });
      if (res.data.success) {
        showSuccess(t('两步验证启用成功！'));
        setVerificationCode('');
        await onCompleted?.();
      } else {
        showError(res.data.message);
      }
    } catch {
      showError(t('启用2FA失败'));
    } finally {
      setLoading(false);
    }
  };

  const handleRegisterPasskey = async () => {
    if (!passkeyOk || !window.PublicKeyCredential) {
      showInfo(t('当前设备不支持 Passkey'));
      return;
    }
    setPasskeyLoading(true);
    try {
      const beginRes = await API.post('/api/user/passkey/register/begin');
      const { success, message, data } = beginRes.data;
      if (!success) {
        showError(message || t('无法发起 Passkey 注册'));
        return;
      }
      const publicKey = prepareCredentialCreationOptions(
        data?.options || data?.publicKey || data,
      );
      const credential = await navigator.credentials.create({ publicKey });
      const payload = buildRegistrationResult(credential);
      if (!payload) {
        showError(t('Passkey 注册失败，请重试'));
        return;
      }
      const finishRes = await API.post(
        '/api/user/passkey/register/finish',
        payload,
      );
      if (finishRes.data.success) {
        showSuccess(t('Passkey 注册成功'));
        await onCompleted?.();
      } else {
        showError(finishRes.data.message || t('Passkey 注册失败，请重试'));
      }
    } catch (error) {
      if (error?.name === 'AbortError') {
        showInfo(t('已取消 Passkey 注册'));
      } else {
        showError(t('Passkey 注册失败，请重试'));
      }
    } finally {
      setPasskeyLoading(false);
    }
  };

  const awaitingFirstLoad = visible && !initialLoadRef.current;
  const showSpin = initLoading || (awaitingFirstLoad && !setupData);
  const showFailedHint =
    visible && !initLoading && !setupData && initialLoadRef.current;

  const renderFooter = () => {
    if (showSpin) {
      return null;
    }
    if (!setupData) {
      return (
        <Button type='primary' theme='solid' onClick={() => loadSetup()}>
          {t('重试')}
        </Button>
      );
    }
    return (
      <>
        {currentStep > 0 && (
          <Button
            onClick={() => setCurrentStep((s) => s - 1)}
            className='!rounded-lg'
          >
            {t('上一步')}
          </Button>
        )}
        {currentStep < 2 ? (
          <Button
            type='primary'
            theme='solid'
            onClick={() => setCurrentStep((s) => s + 1)}
            className='!rounded-lg !bg-slate-600 hover:!bg-slate-700'
          >
            {t('下一步')}
          </Button>
        ) : (
          <Button
            type='primary'
            theme='solid'
            loading={loading}
            onClick={handleEnable2FA}
            className='!rounded-lg !bg-slate-600 hover:!bg-slate-700'
          >
            {t('完成设置并启用两步验证')}
          </Button>
        )}
      </>
    );
  };

  return (
    <Modal
      title={
        <div className='flex items-center'>
          <IconShield className='mr-2 text-slate-600' />
          {t('设置两步验证')}
        </div>
      }
      visible={visible}
      footer={renderFooter()}
      closable={false}
      closeOnEsc={false}
      maskClosable={false}
      zIndex={2000}
      width={720}
      style={{ maxWidth: '96vw' }}
      maskStyle={maskStyle}
      bodyStyle={{ maxHeight: '85vh', overflowY: 'auto' }}
    >
      <div className='space-y-4'>
        <Banner
          type='warning'
          fullMode={false}
          description={t('force_2fa.setup_modal_banner')}
        />

        {showSpin && (
          <div className='flex justify-center py-10'>
            <Spin size='large' />
          </div>
        )}

        {showFailedHint && (
          <Typography.Text type='tertiary' className='block text-center py-2'>
            {t('force_2fa.setup_load_failed_hint')}
          </Typography.Text>
        )}

        {setupData && (
          <div className='space-y-6'>
            <Steps type='basic' size='small' current={currentStep}>
              <Steps.Step
                title={t('扫描二维码')}
                description={t('使用认证器应用扫描二维码')}
              />
              <Steps.Step
                title={t('保存备用码')}
                description={t('保存备用码以备不时之需')}
              />
              <Steps.Step
                title={t('验证设置')}
                description={t('输入验证码完成设置')}
              />
            </Steps>

            <div className='rounded-xl'>
              {currentStep === 0 && (
                <div>
                  <Paragraph className='text-gray-600 dark:text-gray-300 mb-4'>
                    {t(
                      '使用认证器应用（如 Google Authenticator、Microsoft Authenticator）扫描下方二维码：',
                    )}
                  </Paragraph>
                  <div className='flex justify-center mb-4'>
                    <div className='bg-white p-4 rounded-lg shadow-sm'>
                      <QRCodeSVG value={setupData.qr_code_data} size={180} />
                    </div>
                  </div>
                  <div className='bg-blue-50 dark:bg-blue-900 rounded-lg p-3'>
                    <Text className='text-blue-800 dark:text-blue-200 text-sm'>
                      {t('或手动输入密钥：')}
                      <Text code copyable className='ml-2'>
                        {setupData.secret}
                      </Text>
                    </Text>
                  </div>
                </div>
              )}

              {currentStep === 1 && (
                <BackupCodesBlock
                  codes={setupData.backup_codes}
                  title={t('备用恢复代码')}
                  t={t}
                  onCopy={() => {
                    const codesText = setupData.backup_codes.join('\n');
                    copyTextToClipboard(codesText, t('备用码已复制到剪贴板'));
                  }}
                />
              )}

              {currentStep === 2 && (
                <Input
                  placeholder={t('输入认证器应用显示的6位数字验证码')}
                  value={verificationCode}
                  onChange={setVerificationCode}
                  size='large'
                  maxLength={6}
                  className='!rounded-lg'
                />
              )}
            </div>
          </div>
        )}

        <Divider margin='12px' />
        <div className='flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3'>
          <Typography.Text type='tertiary' size='small'>
            {t('force_2fa.setup_passkey_hint')}
          </Typography.Text>
          <Button
            type='primary'
            theme='light'
            icon={<IconKey />}
            loading={passkeyLoading}
            disabled={!passkeyOk}
            onClick={handleRegisterPasskey}
          >
            {t('注册 Passkey')}
          </Button>
        </div>
      </div>
    </Modal>
  );
}
