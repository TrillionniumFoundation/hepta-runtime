function methods(raw){
 const lines=raw.match(/.*(?:\n|$)/g).filter(Boolean),out={};
 for(let i=0;i<lines.length;i++){
  const m=/^([ \t]+)def (test_\w+)\(/.exec(lines[i]);if(!m)continue;
  let end=i+1;
  while(end<lines.length){if(lines[end].trim()&&lines[end].match(/^[ \t]*/)[0].length<=m[1].length)break;end++;}
  if(out[m[2]])throw Error("duplicate test method");
  out[m[2]]=lines.slice(i,end).join("");
 }
 return out;
}
