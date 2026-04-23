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

import React, { useCallback, useContext, useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { API } from '../../helpers';
import { FORCE2FA_SETUP_EVENT } from '../../helpers/force2faSetupSignal';
import { UserContext } from '../../context/User';
import Force2FASetupModal from './Force2FASetupModal';

export default function Force2FASetupOverlay() {
  const location = useLocation();
  const navigate = useNavigate();
  const [userState] = useContext(UserContext);
  const [visible, setVisible] = useState(false);
  const openedCheckRef = useRef(false);

  const stripSetupQuery = useCallback(() => {
    const q = new URLSearchParams(location.search);
    if (q.get('setup2fa') !== '1') return;
    q.delete('setup2fa');
    const s = q.toString();
    navigate(
      { pathname: location.pathname, search: s ? `?${s}` : '' },
      { replace: true },
    );
  }, [location.pathname, location.search, navigate]);

  const tryCloseIfSatisfied = useCallback(async () => {
    try {
      const [st, pk] = await Promise.all([
        API.get('/api/user/2fa/status', { skipErrorHandler: true }).catch(
          () => null,
        ),
        API.get('/api/user/passkey', { skipErrorHandler: true }).catch(
          () => null,
        ),
      ]);
      const totpOn = st?.data?.success && st.data.data?.enabled;
      const pkOn = pk?.data?.success && pk?.data.data?.enabled;
      if (totpOn || pkOn) {
        setVisible(false);
        stripSetupQuery();
      }
    } catch {
      // ignore
    }
  }, [stripSetupQuery]);

  // 须在未登录时也注册监听：否则登录页首屏 effect 因无 user 直接 return，登录后 [] 不重复执行，emit 会丢失
  useEffect(() => {
    const onForce = () => {
      if (!localStorage.getItem('user')) return;
      setVisible(true);
    };
    window.addEventListener(FORCE2FA_SETUP_EVENT, onForce);
    return () => window.removeEventListener(FORCE2FA_SETUP_EVENT, onForce);
  }, []);

  // 依赖用户上下文：登录成功后 localStorage 已有 user，但仅 location.search 可能已在首帧就绪而漏跑
  useEffect(() => {
    if (!localStorage.getItem('user')) return;
    const q = new URLSearchParams(location.search);
    if (q.get('setup2fa') !== '1') return;
    setVisible(true);
  }, [location.search, userState?.user?.id]);

  useEffect(() => {
    if (!visible) {
      openedCheckRef.current = false;
      return;
    }
    if (openedCheckRef.current) return;
    openedCheckRef.current = true;
    tryCloseIfSatisfied();
  }, [visible, tryCloseIfSatisfied]);

  if (!localStorage.getItem('user')) {
    return null;
  }

  return (
    <Force2FASetupModal visible={visible} onCompleted={tryCloseIfSatisfied} />
  );
}
