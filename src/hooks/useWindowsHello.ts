import { useEffect, useState } from 'react';
import { loadWindowsHelloRecord } from '../lib/storage';
import { isWindowsNativeVault, isWindowsHelloDisposable, windowsHelloPlatformAvailable, type WindowsHelloRecord } from '../lib/windowsHello';

export function useWindowsHello(vaultId?: string) {
  const native=isWindowsNativeVault(), enabled=isWindowsHelloDisposable();
  const [available,setAvailable]=useState(false);
  const [saved,setSaved]=useState<{vaultId:string;record?:WindowsHelloRecord}>();
  useEffect(()=>{
    if(!enabled)return;
    let active=true;
    windowsHelloPlatformAvailable().then(v=>{if(active)setAvailable(v);});
    if(vaultId)loadWindowsHelloRecord(vaultId).then(record=>{if(active)setSaved({vaultId,record});}).catch(()=>{});
    return ()=>{active=false;};
  },[enabled,vaultId]);
  return {native,enabled,available,saved:saved?.vaultId===vaultId?saved?.record:undefined,setSaved};
}
