/*
Copyright (C) 2025 QuantumNous
*/

import React from 'react';
import { Button } from '@douyinfe/semi-ui';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { ArrowLeft } from 'lucide-react';
import OutboundUrlWhitelistSetting from '../components/settings/OutboundUrlWhitelistSetting';

const OutboundUrlWhitelistPage = () => {
  const { t } = useTranslation();
  const navigate = useNavigate();

  return (
    <div className='mt-[60px] px-2 max-w-5xl mx-auto pb-8'>
      <div className='mb-4'>
        <Button
          theme='borderless'
          type='tertiary'
          icon={<ArrowLeft size={18} />}
          onClick={() => navigate('/console/setting')}
        >
          {t('返回系统设置') || '返回系统设置'}
        </Button>
      </div>
      <OutboundUrlWhitelistSetting />
    </div>
  );
};

export default OutboundUrlWhitelistPage;
