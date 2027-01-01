(name,text,value)=>{
  // Only the EPSS value may use this comparison sign. Check the rest unchanged.
  if(name==='EPSS' && value.trim()==='>99.99%')text=text.replace('>99.99%','')
  return text.includes(name) && !!value.trim() &&
    !/[{}<>]|&(?:lt|gt);|escape\(|help_for|\.get\(/i.test(text)
}
